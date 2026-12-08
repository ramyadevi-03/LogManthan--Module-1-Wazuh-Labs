param(
    [Parameter(Mandatory = $true)]
    [string]$LogLine
)

$ErrorActionPreference = "Stop"
if ($LogLine -match "[`r`n]" -or $LogLine.Length -gt 4096) {
    throw "LogLine must be a single line of at most 4096 characters."
}

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$compose = Join-Path $root "infrastructure\docker-compose.yml"
$envFile = Join-Path $root ".env"
$agent = docker compose --env-file $envFile -f $compose ps -q wazuh.agent
if ($LASTEXITCODE -ne 0 -or -not $agent) {
    throw "The Wazuh reference agent is not running."
}

$newLog = $false
docker exec $agent test -f /var/log/lab/lab02/events.log
if ($LASTEXITCODE -ne 0) {
    docker exec $agent sh -c "mkdir -p /var/log/lab/lab02 && touch /var/log/lab/lab02/events.log"
    if ($LASTEXITCODE -ne 0) {
        throw "Could not initialize the Lab 2 event log."
    }
    $newLog = $true
}
if ($newLog) {
    docker compose --env-file $envFile -f $compose restart wazuh.agent
    if ($LASTEXITCODE -ne 0) {
        throw "Could not restart the reference agent to open the Lab 2 log."
    }
    & (Join-Path $root "scripts\health.ps1")
}

$payload = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($LogLine + "`n"))
docker exec $agent sh -c "printf '%s' '$payload' | base64 -d >> /var/log/lab/lab02/events.log"
if ($LASTEXITCODE -ne 0) {
    throw "Could not append the controlled Lab 2 event."
}
Write-Output "Appended one controlled line to /var/log/lab/lab02/events.log."
