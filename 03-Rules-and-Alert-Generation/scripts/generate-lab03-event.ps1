param(
    [Parameter(Mandatory = $true)]
    [Alias("LogLine")]
    [string[]]$LogLines,
    [int[]]$DelayBeforeSeconds = @()
)

$ErrorActionPreference = "Stop"
if ($LogLines.Count -lt 1) {
    throw "Provide at least one event line."
}
foreach ($line in $LogLines) {
    if ([string]::IsNullOrWhiteSpace($line) -or $line -match "[`r`n]" -or $line.Length -gt 4096) {
        throw "Each event must be a non-empty single line of at most 4096 characters."
    }
}
if ($DelayBeforeSeconds.Count -eq 0) {
    $DelayBeforeSeconds = @(0) * $LogLines.Count
}
if ($DelayBeforeSeconds.Count -ne $LogLines.Count -or ($DelayBeforeSeconds | Where-Object { $_ -lt 0 -or $_ -gt 120 })) {
    throw "Provide one delay from 0 to 120 seconds per event line."
}

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$compose = Join-Path $root "infrastructure\docker-compose.yml"
$envFile = Join-Path $root ".env"
$agent = docker compose --env-file $envFile -f $compose ps -q wazuh.agent
if ($LASTEXITCODE -ne 0 -or -not $agent) {
    throw "The Wazuh reference agent is not running."
}

$newLog = $false
docker exec $agent test -f /var/log/lab/lab03/events.log
if ($LASTEXITCODE -ne 0) {
    docker exec $agent sh -c "mkdir -p /var/log/lab/lab03 && touch /var/log/lab/lab03/events.log"
    if ($LASTEXITCODE -ne 0) {
        throw "Could not initialize the Lab 3 event log."
    }
    $newLog = $true
}
if ($newLog) {
    docker compose --env-file $envFile -f $compose restart wazuh.agent
    if ($LASTEXITCODE -ne 0) {
        throw "Could not restart the reference agent to open the Lab 3 log."
    }
    & (Join-Path $root "scripts\health.ps1")
}

for ($index = 0; $index -lt $LogLines.Count; $index++) {
    if ($DelayBeforeSeconds[$index] -gt 0) {
        Start-Sleep -Seconds $DelayBeforeSeconds[$index]
    }
    $payload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($LogLines[$index] + "`n"))
    docker exec $agent sh -c "printf '%s' '$payload' | base64 -d >> /var/log/lab/lab03/events.log"
    if ($LASTEXITCODE -ne 0) {
        throw "Could not append controlled Lab 3 event $($index + 1)."
    }
}
Write-Output "Appended $($LogLines.Count) controlled line(s) to /var/log/lab/lab03/events.log."
