import os, time, json, urllib.request, urllib.parse

DTRACK_URL = os.environ.get("DTRACK_URL", "http://dtrack-apiserver:8080")
DTRACK_API_KEY = os.environ["DTRACK_API_KEY"]
MATTERMOST_WEBHOOK = os.environ.get("MATTERMOST_WEBHOOK", "")
POLICY_NAME = os.environ.get("KEV_POLICY_NAME", "CISA Known Exploited Vulnerabilities (KEV)")
INTERVAL_SECONDS = int(os.environ.get("SYNC_INTERVAL_SECONDS", "14400"))
KEV_JSON_OUT = "/kev-data/kev-ids.json"

CISA_HOST = "www.cisa.gov"
CISA_PATH = "/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CISA_KEV_URL = "https://" + CISA_HOST + CISA_PATH

alias_cache = dict()


def api_request(path, method="GET", body=None):
    headers = {"X-Api-Key": DTRACK_API_KEY, "Content-Type": "application/json"}
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(f"{DTRACK_URL}{path}", data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=30) as resp:
        raw = resp.read().decode("utf-8")
        return json.loads(raw) if raw else None


def ensure_kev_policy():
    policies = api_request("/api/v1/policy?pageSize=100") or list()
    for p in policies:
        if p.get("name") == POLICY_NAME:
            return p
    return api_request("/api/v1/policy", method="PUT", body={
        "name": POLICY_NAME,
        "operator": "ANY",
        "violationState": "FAIL"
    })


def resolve_all_ids(vuln):
    ids = set()
    primary = (vuln.get("vulnId") or "").strip().upper()
    source = (vuln.get("source") or "").strip()
    if primary:
        ids.add(primary)
    if primary and not primary.startswith("CVE-") and source:
        cache_key = f"{source}:{primary}"
        if cache_key not in alias_cache:
            try:
                enc_src = urllib.parse.quote(source)
                enc_id = urllib.parse.quote(primary)
                full_vuln = api_request(f"/api/v1/vulnerability/source/{enc_src}/vuln/{enc_id}") or dict()
                resolved = set()
                for alias in (full_vuln.get("aliases") or list()):
                    for k in ("cveId", "ghsaId", "osvId", "vulnId"):
                        val = (alias.get(k) or "").strip().upper()
                        if val:
                            resolved.add(val)
                alias_cache[cache_key] = resolved
            except Exception:
                alias_cache[cache_key] = set()
        ids.update(alias_cache[cache_key])
    return ids


def ensure_vuln_exists_in_db(cve_id, kev_item):
    for src in ("NVD", "INTERNAL"):
        try:
            existing = api_request(f"/api/v1/vulnerability/source/{src}/vuln/{urllib.parse.quote(cve_id)}")
            if existing:
                return False
        except Exception:
            pass
    try:
        api_request("/api/v1/vulnerability", method="PUT", body={
            "vulnId": cve_id,
            "source": "INTERNAL",
            "title": kev_item.get("vulnerabilityName", cve_id),
            "description": f"[CISA KEV] {kev_item.get('shortDescription', '')} | Required Action: {kev_item.get('requiredAction', '')} (Due: {kev_item.get('dueDate', 'N/A')})",
            "severity": "CRITICAL" if kev_item.get("knownRansomwareCampaignUse") == "Known" else "HIGH",
            "published": f"{kev_item.get('dateAdded', '2026-01-01')}T00:00:00Z"
        })
        return True
    except Exception:
        return False


def run_kev_audit():
    print("[CISA-KEV] Fetching live CISA KEV catalog...", flush=True)
    req = urllib.request.Request(CISA_KEV_URL, headers={"User-Agent": "SBOM-KEV-Monitor/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        kev_data = json.loads(resp.read().decode("utf-8"))

    kev_map = dict()
    for v in (kev_data.get("vulnerabilities") or list()):
        cve_id = v.get("cveID", "").strip().upper()
        if cve_id:
            kev_map[cve_id] = v
    print(f"[CISA-KEV] Loaded {len(kev_map)} KEV entries.", flush=True)

    # Export KEV CVE IDs for the Frontend UI badges
    os.makedirs(os.path.dirname(KEV_JSON_OUT), exist_ok=True)
    with open(KEV_JSON_OUT, "w", encoding="utf-8") as fp:
        json.dump(sorted(kev_map.keys()), fp)

    # Ensure CISA KEV entries exist in the global Vulnerabilities list
    created_count = 0
    for cve_id, item in list(kev_map.items()):
        if ensure_vuln_exists_in_db(cve_id, item):
            created_count += 1
    if created_count:
        print(f"[CISA-KEV] Added {created_count} new CISA KEV entries to Vulnerabilities list.", flush=True)

    policy = ensure_kev_policy()
    existing_cves = set()
    for c in (policy.get("policyConditions") or list()):
        if c.get("subject") == "VULNERABILITY_ID":
            existing_cves.add(c.get("value", "").strip().upper())

    projects = api_request("/api/v1/project?pageSize=500") or list()
    matched_ids = set()
    alerts = list()

    # Trigger full portfolio vulnerability analysis on every 4-hour cycle
    print(f"[CISA-KEV] Triggering vulnerability analysis across {len(projects)} projects...", flush=True)
    for proj in projects:
        try:
            api_request(f"/api/v1/finding/project/{proj['uuid']}/analyze", method="POST")
        except Exception:
            pass
    time.sleep(8)

    for proj in projects:
        findings = api_request(f"/api/v1/finding/project/{proj['uuid']}") or list()
        has_kev = False
        for f in findings:
            vuln = f.get("vulnerability") or dict()
            analysis = f.get("analysis") or dict()
            if analysis.get("isSuppressed", False):
                continue
            candidate_ids = resolve_all_ids(vuln)
            kev_hits = candidate_ids.intersection(kev_map.keys())
            if kev_hits:
                has_kev = True
                cve_match = next(iter(sorted(kev_hits)))
                primary_id = (vuln.get("vulnId") or cve_match).strip().upper()
                matched_ids.add(primary_id)
                matched_ids.add(cve_match)
                info = kev_map[cve_match]
                comp = f.get("component") or dict()
                alerts.append(
                    f"- **{proj['name']} ({proj.get('version', 'N/A')})**: `{cve_match}` "
                    f"in `{comp.get('name')}@{comp.get('version')}` - {info.get('vulnerabilityName')} (Due: {info.get('dueDate')})"
                )

        if has_kev:
            current_tags = proj.get("tags") or list()
            tag_names = [t.get("name") for t in current_tags]
            if "CISA-KEV" not in tag_names:
                new_tags = list(current_tags) + [{"name": "CISA-KEV"}]
                api_request(f"/api/v1/project/{proj['uuid']}", method="PATCH", body={"tags": new_tags})

    for vid in (matched_ids - existing_cves):
        api_request(f"/api/v1/policy/{policy['uuid']}/condition", method="PUT", body={
            "subject": "VULNERABILITY_ID",
            "operator": "IS",
            "value": vid
        })

    if alerts and MATTERMOST_WEBHOOK and MATTERMOST_WEBHOOK != "PASTE_YOUR_MATTERMOST_WEBHOOK_HERE":
        unique_alerts = sorted(set(alerts))
        text = "#### :rotating_light: CISA KEV Active Exploit Match Detected\n" + "\n".join(unique_alerts)
        payload = json.dumps({"text": text}).encode("utf-8")
        mm_req = urllib.request.Request(MATTERMOST_WEBHOOK, data=payload, headers={"Content-Type": "application/json"}, method="POST")
        urllib.request.urlopen(mm_req, timeout=15).read()

    print(f"[CISA-KEV] Audit complete. Active KEV matches: {len(alerts)}", flush=True)


if __name__ == "__main__":
    time.sleep(10)
    while True:
        try:
            run_kev_audit()
        except Exception as e:
            print(f"[CISA-KEV] Error: {e}", flush=True)
        time.sleep(INTERVAL_SECONDS)
