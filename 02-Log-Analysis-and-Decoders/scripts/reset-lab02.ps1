$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$compose = Join-Path $root "infrastructure\docker-compose.yml"
$envFile = Join-Path $root ".env"
$agent = docker compose --env-file $envFile -f $compose ps -q wazuh.agent
if ($LASTEXITCODE -ne 0 -or -not $agent) {
    throw "The Wazuh reference agent is not running."
}

$archive = "events-archive-$(Get-Date -Format 'yyyyMMddTHHmmssfff').log"
docker exec $agent sh -c 'mkdir -p /var/log/lab/lab02; if [ -f /var/log/lab/lab02/events.log ]; then mv /var/log/lab/lab02/events.log "/var/log/lab/lab02/$1"; fi; touch /var/log/lab/lab02/events.log' lab02-reset $archive
if ($LASTEXITCODE -ne 0) {
    throw "Could not rotate the Lab 2 event log."
}
docker compose --env-file $envFile -f $compose restart wazuh.agent
if ($LASTEXITCODE -ne 0) {
    throw "Could not restart the reference agent after rotating the Lab 2 log."
}
& (Join-Path $root "scripts\health.ps1")
Write-Output "Archived the prior Lab 2 event file as $archive; no Lab 1 data or Docker volumes were removed."
