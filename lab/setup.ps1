# Starts the lab next to a running wazuh-docker single-node stack and wires everything:
# n8n (workflow + credentials), Mailpit and a Wazuh agent. Then fires a fake SSH attack
# and writes a set of sample alerts (file integrity, CVEs, Windows, malware...) into the indexer.
# Nothing is installed on the Wazuh manager: the workflow reads the alerts from the indexer.
# Usage (from this folder):  powershell -ExecutionPolicy Bypass -File setup.ps1 [-Language tr]
param([string]$Language = 'en', [string]$DashboardUrl = 'https://localhost')
$ErrorActionPreference = 'Stop'
$lab = $PSScriptRoot
$root = Split-Path $lab
$manager = 'single-node-wazuh.manager-1'
$agent = 'wazuh-alert-lab-web01-1'
$n8n = 'wazuh-alert-lab-n8n-1'

# Docker prints progress on stderr; Windows PowerShell 5 would treat that as an error
function Invoke-Docker {
    $ErrorActionPreference = 'Continue'
    $out = & docker @args 2>&1 | ForEach-Object { "$_" }
    if ($LASTEXITCODE -ne 0) { throw "docker $($args -join ' ') failed (exit $LASTEXITCODE): $($out | Select-Object -Last 5)" }
    return $out
}
# Copy a text file into a container with LF line endings (Windows checkouts may have CRLF)
function Copy-ToContainer($file, $target) {
    $tmp = Join-Path $env:TEMP ([IO.Path]::GetFileName($file))
    [IO.File]::WriteAllText($tmp, ((Get-Content $file -Raw) -replace "`r`n", "`n"))
    Invoke-Docker cp $tmp $target | Out-Null
    Remove-Item $tmp
}

# --- 0. Wazuh must be running ----------------------------------------------
$running = docker ps --filter "name=$manager" --format '{{.Names}}'
if (-not $running) {
    Write-Host 'The Wazuh lab is not running. Start the wazuh-docker single-node stack first:' -ForegroundColor Yellow
    Write-Host '  git clone -b v4.14.11 https://github.com/wazuh/wazuh-docker.git'
    Write-Host '  cd wazuh-docker/single-node'
    Write-Host '  docker compose -f generate-indexer-certs.yml run --rm generator'
    Write-Host '  docker compose up -d'
    exit 1
}

# --- 1. Files n8n imports ---------------------------------------------------
New-Item -ItemType Directory -Force "$lab\import" | Out-Null
$credentials = @(
    @{ id = 'wazuhSmtp0000001'; name = 'SMTP'; type = 'smtp'
       data = @{ user = 'n8n'; password = 'lab'; host = 'mailpit'; port = 1025; secure = $false; disableStartTls = $true } },
    # Lab: the wazuh-docker default admin. In production use a read-only user (README).
    @{ id = 'wazuhIndexer0001'; name = 'Wazuh indexer'; type = 'httpBasicAuth'
       data = @{ user = 'admin'; password = 'SecretPassword' } }
)
[IO.File]::WriteAllText("$lab\import\credentials.json", (ConvertTo-Json $credentials -Depth 5))
# Lab settings: level 7 and up (so file integrity shows too), language, dashboard link
$workflow = Get-Content "$root\workflow\wazuh-alert-email.json" -Raw -Encoding UTF8
$workflow = $workflow -replace "min_level: 10,", "min_level: 7, "
$workflow = $workflow -replace "language: 'en',", "language: '$Language',"
$workflow = $workflow -replace "dashboard_url: '',", "dashboard_url: '$DashboardUrl',"
[IO.File]::WriteAllText("$lab\import\workflow.json", $workflow)

# --- 2. Containers ----------------------------------------------------------
Push-Location $lab
Write-Host 'Starting n8n, Mailpit and the agent web01...'
Invoke-Docker compose up -d --remove-orphans | Out-Null
Pop-Location

# A web01 left over from an earlier lab (container removed, still registered) blocks the new one
foreach ($line in (docker exec $manager /var/ossec/bin/agent_control -l)) {
    if ($line -match 'ID: (\d+), Name: web01,.*(Disconnected|Never connected)') {
        Invoke-Docker exec $manager /var/ossec/bin/manage_agents -r $Matches[1] | Out-Null
    }
}

# --- 3. Agent: watch a test log ----------------------------------------------
Invoke-Docker exec $agent sh -c ("touch /var/log/test-auth.log; grep -q test-auth.log /var/ossec/etc/ossec.conf || " +
    "sed -i 's#</ossec_config>#  <localfile><log_format>syslog</log_format><location>/var/log/test-auth.log</location></localfile>\n</ossec_config>#' /var/ossec/etc/ossec.conf; " +
    "/var/ossec/bin/wazuh-control restart") | Out-Null
Copy-ToContainer "$lab\simulate-attack.sh" "${agent}:/simulate-attack.sh"

# --- 4. n8n: owner account, credentials, workflow ---------------------------
for ($i = 0; $i -lt 60; $i++) {
    try { if ((Invoke-WebRequest -UseBasicParsing http://localhost:5678/healthz/readiness -TimeoutSec 5).StatusCode -eq 200) { break } } catch { Start-Sleep 3 }
}
try {
    $owner = @{ email = 'admin@lab.example.com'; firstName = 'Lab'; lastName = 'Admin'; password = 'Lab-only-pass-123' } | ConvertTo-Json
    Invoke-WebRequest -UseBasicParsing http://localhost:5678/rest/owner/setup -Method Post -ContentType 'application/json' -Body $owner | Out-Null
} catch { }   # already set up
Invoke-Docker exec $n8n n8n import:credentials --input=/import/credentials.json | Out-Null
Invoke-Docker exec $n8n n8n import:workflow --input=/import/workflow.json | Out-Null
Invoke-Docker exec $n8n n8n publish:workflow --id=wazuhAlertMail | Out-Null
Write-Host 'n8n: workflow imported and published (runs every minute).'

Write-Host 'Waiting for the agent to connect...'
for ($i = 0; $i -lt 30; $i++) {
    if ((docker exec $manager /var/ossec/bin/agent_control -l) -match 'web01.*Active') { break }
    Start-Sleep 5
}
Start-Sleep 10

# --- 5. Test alerts ---------------------------------------------------------
Invoke-Docker exec $agent sh /simulate-attack.sh | Out-Null
& "$lab\send-sample-alerts.ps1" | Out-Null
Write-Host ''
Write-Host 'Done. A fake SSH attack on web01 was written and sample alerts were added to the indexer.'
Write-Host 'The workflow runs every minute and reads alerts 45 seconds behind, so emails arrive within about two minutes:'
Write-Host '  - one email for everything from the attacking IP (several rules, several systems)'
Write-Host '  - one email per kind of alert for the rest (file integrity on 3 systems, CVEs, Windows, malware...)'
Write-Host ''
Write-Host '  Emails:  http://localhost:8025'
Write-Host '  n8n:     http://localhost:5678   (admin@lab.example.com / Lab-only-pass-123), see Executions'
Write-Host ''
Write-Host 'More tests:'
Write-Host "  docker exec $agent sh /simulate-attack.sh 198.51.100.23    (another attacker)"
Write-Host '  powershell -File send-sample-alerts.ps1                   (the sample alerts again: held for 30 min, then one update email)'
Write-Host '  powershell -File send-sample-alerts.ps1 -Flood 40         (the same rule on 40 servers -> one email)'
