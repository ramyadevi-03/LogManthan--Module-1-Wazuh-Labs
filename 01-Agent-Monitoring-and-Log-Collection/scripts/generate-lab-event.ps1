$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$compose = Join-Path $root "infrastructure\docker-compose.yml"
docker compose --env-file (Join-Path $root ".env") -f $compose --profile tools run --rm event-generator
if ($LASTEXITCODE -ne 0) {
    throw "Could not write the controlled test event."
}
Write-Output "One harmless test line was written to the agent's shared auth log."
