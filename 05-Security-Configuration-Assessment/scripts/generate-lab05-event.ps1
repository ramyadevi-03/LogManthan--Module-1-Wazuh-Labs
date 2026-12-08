param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("initial", "remediated")]
    [string]$State
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$compose = Join-Path $root "infrastructure\docker-compose.yml"
$envFile = Join-Path $root ".env"
$agent = docker compose --env-file $envFile -f $compose ps -q wazuh.agent
$manager = docker compose --env-file $envFile -f $compose ps -q wazuh.manager
if ($LASTEXITCODE -ne 0 -or -not $agent -or -not $manager) {
    throw "The Wazuh reference agent and Manager must be running."
}

$beforeScanLines = @(docker exec $agent python3 /lab05-ops.py --operation scan-count)
if ($LASTEXITCODE -ne 0) {
    throw "Could not read the agent SCA scan log."
}
$beforeScan = ($beforeScanLines -join [Environment]::NewLine) | ConvertFrom-Json

$fixtureLines = @(docker exec $agent python3 /lab05-ops.py --operation $State)
if ($LASTEXITCODE -ne 0) {
    throw "Could not apply the '$State' Lab 5 training configuration."
}
$fixture = ($fixtureLines -join [Environment]::NewLine) | ConvertFrom-Json
if ($fixture.state -cne $State -or $fixture.files.Count -ne 5) {
    throw "The Lab 5 fixture helper returned an unexpected state."
}

docker compose --env-file $envFile -f $compose restart wazuh.agent | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Could not restart the reference agent to trigger SCA."
}
& (Join-Path $root "scripts\health.ps1")
if ($LASTEXITCODE -ne 0) {
    throw "Wazuh services are not healthy after the Lab 5 scan restart."
}
$agent = docker compose --env-file $envFile -f $compose ps -q wazuh.agent
$manager = docker compose --env-file $envFile -f $compose ps -q wazuh.manager

$scanComplete = $false
for ($attempt = 0; $attempt -lt 60; $attempt++) {
    $scanLines = @(docker exec $agent python3 /lab05-ops.py --operation scan-count)
    if ($LASTEXITCODE -ne 0) {
        throw "Could not read updated SCA scan state from the agent."
    }
    $scan = ($scanLines -join [Environment]::NewLine) | ConvertFrom-Json
    if (
        [int]$scan.completed_scans -gt [int]$beforeScan.completed_scans -and
        [int]$scan.policy_evaluations -gt [int]$beforeScan.policy_evaluations
    ) {
        $scanComplete = $true
        break
    }
    Start-Sleep -Seconds 5
}
if (-not $scanComplete) {
    $recent = docker exec $agent sh -c "grep -i sca /var/ossec/logs/ossec.log | tail -25"
    throw "A new Lab 5 SCA scan did not finish. Recent agent log: $($recent -join ' ')"
}

$agentStatus = (docker exec $manager /var/ossec/bin/agent_control -i 001 2>&1) -join " "
if ($agentStatus -notmatch 'Status:\s+Active') {
    throw "Reference agent 001 is not Active after the SCA scan."
}
Write-Output "Applied $State Lab 5 training fixtures and verified a completed native SCA scan."
