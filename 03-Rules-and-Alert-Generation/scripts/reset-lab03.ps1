$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$compose = Join-Path $root "infrastructure\docker-compose.yml"
$envFile = Join-Path $root ".env"
$agent = docker compose --env-file $envFile -f $compose ps -q wazuh.agent
if ($LASTEXITCODE -ne 0 -or -not $agent) {
    throw "The Wazuh reference agent is not running."
}

$archive = "events-archive-$(Get-Date -Format 'yyyyMMddTHHmmssfff').log"
docker exec $agent sh -c 'mkdir -p /var/log/lab/lab03; if [ -f /var/log/lab/lab03/events.log ]; then mv /var/log/lab/lab03/events.log "/var/log/lab/lab03/$1"; fi; touch /var/log/lab/lab03/events.log' lab03-reset $archive
if ($LASTEXITCODE -ne 0) {
    throw "Could not rotate the Lab 3 event log."
}
docker compose --env-file $envFile -f $compose restart wazuh.agent
if ($LASTEXITCODE -ne 0) {
    throw "Could not restart the reference agent after rotating the Lab 3 log."
}
& (Join-Path $root "scripts\health.ps1")
Write-Output "Archived the prior Lab 3 event file as $archive; no Lab 1/2 files or Docker volumes were removed."
