$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$compose = Join-Path $root "infrastructure\docker-compose.yml"
$envFile = Join-Path $root ".env"
$labDirectory = Join-Path $root "labs\lab06-vulnerability-detection"

& (Join-Path $PSScriptRoot "health.ps1")
& (Join-Path $PSScriptRoot "generate-lab06-event.ps1") -State vulnerable

$manager = docker compose --env-file $envFile -f $compose --profile lab06 ps -q wazuh.manager
$preLines = @(docker exec $manager /var/ossec/framework/python/bin/python3 /lab-scripts/lab06_capture.py --phase pre-remediation)
if ($LASTEXITCODE -ne 0) { throw "Could not capture pre-remediation inventory." }
$pre = ($preLines -join [Environment]::NewLine) | ConvertFrom-Json

& (Join-Path $PSScriptRoot "remediate-lab06.ps1")
$manager = docker compose --env-file $envFile -f $compose --profile lab06 ps -q wazuh.manager
Start-Sleep -Seconds 120
$postLines = @(docker exec $manager /var/ossec/framework/python/bin/python3 /lab-scripts/lab06_capture.py --phase post-remediation)
if ($LASTEXITCODE -ne 0) { throw "Could not capture post-remediation inventory." }
$post = ($postLines -join [Environment]::NewLine) | ConvertFrom-Json

if ($pre.agent_id -ne "002" -or $post.agent_id -ne "002" -or $pre.package_count -lt 1) {
    throw "Lab 6 live inventory evidence is incomplete."
}
$pre | ConvertTo-Json -Depth 30 | Set-Content (Join-Path $labDirectory "verified-pre-remediation-inventory.json") -Encoding UTF8
$post | ConvertTo-Json -Depth 30 | Set-Content (Join-Path $labDirectory "verified-post-remediation-inventory.json") -Encoding UTF8

Write-Output "Pre-remediation package inventory: $($pre.package_count) indexed package records."
Write-Output "Post-remediation package inventory: $($post.package_count) indexed package records."
Write-Output "Native vulnerability inventory records: pre=$($pre.vulnerability_count), post=$($post.vulnerability_count)."
