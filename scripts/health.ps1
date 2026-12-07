$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$compose = Join-Path $root "infrastructure\docker-compose.yml"
$services = @("wazuh.indexer", "wazuh.manager", "wazuh.dashboard", "wazuh.agent")
$envFile = Join-Path $root ".env"
$deadline = (Get-Date).AddMinutes(3)
do {
    $unhealthy = @()
    foreach ($service in $services) {
        $container = docker compose --env-file $envFile -f $compose ps -q $service
        if ($LASTEXITCODE -ne 0 -or -not $container) {
            $unhealthy += "$service (not created)"
            continue
        }
        $health = docker inspect --format "{{if .State.Health}}{{.State.Health.Status}}{{else}}{{.State.Status}}{{end}}" $container
        if ($LASTEXITCODE -ne 0 -or $health -ne "healthy") {
            $unhealthy += "$service ($health)"
        }
    }
    if ($unhealthy.Count -eq 0) {
        break
    }
    if ((Get-Date) -ge $deadline) {
        docker compose --env-file $envFile -f $compose ps
        if ($LASTEXITCODE -ne 0) {
            throw "Could not query Compose service health."
        }
        throw "Services did not become healthy within three minutes: $($unhealthy -join ', ')"
    }
    Start-Sleep -Seconds 5
} while ($true)
docker compose --env-file $envFile -f $compose ps
if ($LASTEXITCODE -ne 0) {
    throw "Could not query Compose service health."
}
Write-Output "All Wazuh services report healthy."
