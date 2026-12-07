param(
    [ValidateSet("vulnerable", "remediated")]
    [string]$State = "vulnerable"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$compose = Join-Path $root "infrastructure\docker-compose.yml"
$envFile = Join-Path $root ".env"
$endpoint = docker compose --env-file $envFile -f $compose --profile lab06 ps -q lab06-vulnerable-endpoint
if ($LASTEXITCODE -ne 0 -or -not $endpoint) {
    throw "The isolated Lab 6 endpoint must be running."
}
$operation = if ($State -eq "remediated") { "remediate" } else { "vulnerable" }
$lines = @(docker exec $endpoint python3 /lab06-ops.py --operation $operation)
if ($LASTEXITCODE -ne 0) {
    throw "Could not apply the Lab 6 package state."
}
$result = ($lines -join [Environment]::NewLine) | ConvertFrom-Json
docker compose --env-file $envFile -f $compose --profile lab06 restart lab06-vulnerable-endpoint | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Could not restart the Lab 6 endpoint for Syscollector."
}
Write-Output "Applied Lab 6 $($result.state) package state and restarted the isolated endpoint."
