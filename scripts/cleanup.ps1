$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$compose = Join-Path $root "infrastructure\docker-compose.yml"
$confirmation = Read-Host "This permanently deletes all Wazuh named volumes and local lab data. Type DELETE to continue"
if ($confirmation -cne "DELETE") {
    Write-Output "Cleanup cancelled."
    exit 0
}
docker compose --env-file (Join-Path $root ".env") -f $compose down --volumes --remove-orphans
if ($LASTEXITCODE -ne 0) {
    throw "Compose volume cleanup failed."
}
