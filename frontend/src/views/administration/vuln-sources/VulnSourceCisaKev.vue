<template>
  <b-card no-body>
    <b-card-header>
      <strong>CISA Known Exploited Vulnerabilities (KEV)</strong>
    </b-card-header>
    <b-card-body>
      <b-alert show variant="success">
        <strong>Status: Active (Automated 4-Hour Sync)</strong><br />
        Synchronizes directly with CISA's official Known Exploited Vulnerabilities catalog and enforces automated Policy Violation gates across all recorded SBOMs.
      </b-alert>
      <b-form-group label="Feed Source Endpoint">
        <b-form-input readonly value="https://cisa.gov" />
      </b-form-group>
      <b-form-group label="Sync & Policy Enforcement Cadence">
        <b-form-input readonly value="Every 4 Hours + Real-Time SBOM Policy Evaluation" />
      </b-form-group>
      <b-form-group label="Active Policy Gate">
        <b-form-input readonly value="CISA Known Exploited Vulnerabilities (KEV) — Violation State: FAIL" />
      </b-form-group>
    </b-card-body>
  </b-card>
</template>

<script>
export default {
  name: 'VulnSourceCisaKev'
}
</script>
