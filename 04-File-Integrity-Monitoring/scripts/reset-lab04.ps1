$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$compose = Join-Path $root "infrastructure\docker-compose.yml"
$envFile = Join-Path $root ".env"
$agent = docker compose --env-file $envFile -f $compose ps -q wazuh.agent
if ($LASTEXITCODE -ne 0 -or -not $agent) {
    throw "The Wazuh reference agent is not running."
}

$resetLines = @(docker exec $agent python3 /lab04-file-ops.py --operation reset)
if ($LASTEXITCODE -ne 0) {
    throw "Could not safely reset Lab 4 monitored files."
}
$reset = ($resetLines -join [Environment]::NewLine) | ConvertFrom-Json
if ($reset.operation -cne "reset" -or $reset.path -cne "/opt/logmanthan-labs/lab04/monitored") {
    throw "The reset helper returned an unexpected path."
}
Write-Output "Removed $($reset.removed_files.Count) Lab 4 file(s) from the monitored directory."
Write-Output "Docker volumes and Manager/Indexer alert history were not removed. Normal FIM deletion alerts may be generated."
