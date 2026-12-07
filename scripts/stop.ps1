$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
docker compose --env-file (Join-Path $root ".env") -f (Join-Path $root "infrastructure\docker-compose.yml") stop
if ($LASTEXITCODE -ne 0) {
    throw "Wazuh Compose shutdown failed."
}
