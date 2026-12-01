# Configuration
$DtrackUrl         = "http://localhost:8081"
$DtrackApiKey      = "odt_2MnArHLl********************************"
$MattermostWebhook = "YOUR_MATTERMOST_WEBHOOK_URL"
$cisaHost   = "www.cisa.gov"
$CisaKevUrl = "https://" + $cisaHost + "/sites/default/files/feeds/known_exploited_vulnerabilities.json"


$headers = @{ "X-Api-Key" = $DtrackApiKey; "Content-Type" = "application/json" }

Write-Host "[1/3] Fetching live CISA KEV catalog..."
$kevFeed = Invoke-RestMethod -Uri $CisaKevUrl -Method Get
$kevMap  = @{}
foreach ($item in $kevFeed.vulnerabilities) {
    $kevMap[$item.cveID] = $item
}
Write-Host "Loaded $($kevMap.Count) Known Exploited Vulnerabilities from CISA."

Write-Host "[2/3] Checking Dependency-Track projects for KEV matches..."
$projects = Invoke-RestMethod -Uri "$DtrackUrl/api/v1/project?pageSize=500" -Headers $headers
$matchedAlerts = @()

foreach ($proj in $projects) {
    $findings = Invoke-RestMethod -Uri "$DtrackUrl/api/v1/finding/project/$($proj.uuid)" -Headers $headers
    $projHasKev = $false

    foreach ($f in $findings) {
        $vulnId = $f.vulnerability.vulnId
        if ($kevMap.ContainsKey($vulnId) -and -not $f.analysis.isSuppressed) {
            $projHasKev = $true
            $kevInfo = $kevMap[$vulnId]
            $matchedAlerts += "- **$($proj.name) ($($proj.version))**: $vulnId ($($f.component.name) $($f.component.version)) - Due: $($kevInfo.dueDate)"
        }
    }

    # Tag the project in Dependency-Track UI with "CISA-KEV" if matched
    if ($projHasKev) {
        $existingTags = @($proj.tags | ForEach-Object { $_.name })
        if ($existingTags -notcontains "CISA-KEV") {
            $updatedTags = @($proj.tags) + @(@{ name = "CISA-KEV" })
            $patchBody = @{ tags = $updatedTags } | ConvertTo-Json -Depth 4
            Invoke-RestMethod -Uri "$DtrackUrl/api/v1/project/$($proj.uuid)" -Method Patch -Headers $headers -Body $patchBody | Out-Null
            Write-Host "Tagged project $($proj.name) with CISA-KEV."
        }
    }
}

Write-Host "[3/3] Processing alerts..."
if ($matchedAlerts.Count -gt 0) {
    $uniqueAlerts = $matchedAlerts | Select-Object -Unique
    $msgText = "#### :ro	tating_light: CISA KEV Active Exploit Alert`nThe following recorded components match the CISA Known Exploited Vulnerabilities catalog:`n`n" + ($uniqueAlerts -join "`n")
    Write-Host $msgText

    if ($MattermostWebhook -ne "" -and $MattermostWebhook -ne "YOUR_MATTERMOST_WEBHOOK_URL") {
        $payload = @{ text = $msgText } | ConvertTo-Json
        Invoke-RestMethod -Uri $MattermostWebhook -Method Post -ContentType "application/json" -Body $payload | Out-Null
        Write-Host "Sent CISA KEV alert to Mattermost."
    }
} else {
    Write-Host "No active CISA KEV matches found across your portfolio."
}
