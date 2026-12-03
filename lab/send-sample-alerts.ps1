# Lab only: writes tests/sample-alerts.json into the Wazuh indexer with the current time,
# as if the manager had raised them. The workflow picks them up on its next run.
#   powershell -File send-sample-alerts.ps1              all samples
#   powershell -File send-sample-alerts.ps1 -Flood 40    one file-integrity alert on 40 servers
#   powershell -File send-sample-alerts.ps1 -Rule 87105  only the samples of one rule
param([int]$Flood = 0, [string]$Rule = '', [string]$Indexer = 'https://localhost:9200', [string]$User = 'admin', [string]$Password = 'SecretPassword')
$ErrorActionPreference = 'Stop'
$alerts = Get-Content "$PSScriptRoot\..\tests\sample-alerts.json" -Raw -Encoding UTF8 | ConvertFrom-Json
if ($Rule) { $alerts = @($alerts | Where-Object { $_.rule.id -eq $Rule }) }
if ($Flood -gt 0) {
    $template = $alerts | Where-Object { $_.rule.id -eq '550' } | Select-Object -First 1
    $alerts = 1..$Flood | ForEach-Object {
        $a = $template | ConvertTo-Json -Depth 12 | ConvertFrom-Json
        $a.agent.name = 'srv{0:D3}' -f $_; $a.agent.id = '{0:D3}' -f (100 + $_); $a.agent.ip = "10.9.0.$_"
        $a
    }
}
$now = (Get-Date).ToUniversalTime()
$index = 'wazuh-alerts-4.x-' + $now.ToString('yyyy.MM.dd')
$lines = New-Object System.Collections.Generic.List[string]
$n = 0
foreach ($a in $alerts) {
    $n++
    $a | Add-Member -NotePropertyName timestamp -NotePropertyValue $now.AddMilliseconds($n).ToString('yyyy-MM-ddTHH:mm:ss.fff+0000') -Force
    $a | Add-Member -NotePropertyName id -NotePropertyValue ('{0}.{1}' -f [int][double]::Parse((Get-Date -UFormat %s)), (Get-Random -Maximum 9999999)) -Force
    $lines.Add('{"index":{"_index":"' + $index + '"}}')
    $lines.Add(($a | ConvertTo-Json -Depth 12 -Compress))
}
$file = Join-Path $env:TEMP 'wazuh-sample-alerts.ndjson'
[IO.File]::WriteAllText($file, (($lines -join "`n") + "`n"), (New-Object Text.UTF8Encoding $false))
$answer = curl.exe -sk -u "${User}:${Password}" -H 'Content-Type: application/x-ndjson' -X POST "$Indexer/_bulk" --data-binary "@$file"
Remove-Item $file
if ($answer -notmatch '"errors":false') { throw "The indexer did not accept the alerts: $answer" }
Write-Host "Wrote $n sample alert(s) to $index. Emails: http://localhost:8025 (within about two minutes)"
