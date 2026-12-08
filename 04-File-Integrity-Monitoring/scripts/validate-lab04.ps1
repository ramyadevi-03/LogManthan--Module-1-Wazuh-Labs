param(
    [string]$RunId
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$compose = Join-Path $root "infrastructure\docker-compose.yml"
$envFile = Join-Path $root ".env"
$eventScript = Join-Path $PSScriptRoot "generate-lab04-event.ps1"
if (-not $RunId) {
    $RunId = "r4-$([DateTime]::UtcNow.ToString('yyyyMMddTHHmmss'))-$([guid]::NewGuid().ToString('N').Substring(0,8))"
}
if ($RunId -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$') {
    throw "RunId must contain only letters, digits, dots, underscores, or hyphens."
}

& (Join-Path $root "scripts\health.ps1")
$agent = docker compose --env-file $envFile -f $compose ps -q wazuh.agent
$manager = docker compose --env-file $envFile -f $compose ps -q wazuh.manager
if ($LASTEXITCODE -ne 0 -or -not $agent -or -not $manager) {
    throw "The reference agent and Wazuh Manager must be running."
}

function Get-AgentStatus {
    $lines = @(docker exec $manager /var/ossec/bin/agent_control -i 001 2>&1)
    if ($LASTEXITCODE -ne 0) {
        throw "Could not query reference-agent status."
    }
    return ($lines -join " ")
}

function Wait-ForAgentActive {
    for ($attempt = 0; $attempt -lt 12; $attempt++) {
        $status = Get-AgentStatus
        if ($status -match 'Status:\s+Active') {
            return $status
        }
        Start-Sleep -Seconds 5
    }
    throw "Reference agent 001 did not become Active."
}

function Get-FimLogTail {
    $lines = @(docker exec $agent grep wazuh-syscheckd /var/ossec/logs/ossec.log)
    if ($LASTEXITCODE -ne 0) {
        throw "Could not read the agent's syscheck log."
    }
    return @($lines | Select-Object -Last 40)
}

function Assert-BaselineAndRealtime {
    $lines = Get-FimLogTail
    $text = $lines -join "`n"
    foreach ($required in @(
        "Monitoring path: '/opt/logmanthan-labs/lab04/monitored'",
        "File integrity monitoring scan started.",
        "File integrity monitoring scan ended.",
        "Real-time file integrity monitoring started."
    )) {
        if ($text -notmatch [regex]::Escape($required)) {
            throw "FIM baseline/realtime evidence is missing: $required"
        }
    }
    $scanStarted = $text.LastIndexOf("File integrity monitoring scan started.")
    $scanEnded = $text.LastIndexOf("File integrity monitoring scan ended.")
    $realtimeStarted = $text.LastIndexOf("Real-time file integrity monitoring started.")
    if ($scanStarted -lt 0 -or $scanEnded -le $scanStarted -or $realtimeStarted -le $scanEnded) {
        throw "The latest FIM baseline did not complete before real-time monitoring started."
    }
    return $lines
}

function Get-FimScanStartCount {
    $scanLines = @(docker exec $agent grep scan /var/ossec/logs/ossec.log)
    if ($LASTEXITCODE -ne 0) {
        throw "Could not count FIM baseline scans."
    }
    return @($scanLines | Where-Object { $_ -like "*File integrity monitoring scan started.*" }).Count
}

function Invoke-Lab04Operation {
    param(
        [string]$Operation,
        [string]$FileName,
        [string]$Content
    )
    $operationOutput = if ($PSBoundParameters.ContainsKey("Content")) {
        & $eventScript -Operation $Operation -RunId $RunId -FileName $FileName -Content $Content
    } else {
        & $eventScript -Operation $Operation -RunId $RunId -FileName $FileName
    }
    if ($LASTEXITCODE -ne 0) {
        throw "Lab 4 operation '$Operation' failed for $FileName."
    }
    return ($operationOutput | ConvertFrom-Json)
}

function Wait-ForManagerEvent {
    param(
        [string]$FileName,
        [string]$EventType
    )
    for ($attempt = 0; $attempt -lt 20; $attempt++) {
        $lines = @(docker exec $manager grep -F $FileName /var/ossec/logs/alerts/alerts.json)
        if ($LASTEXITCODE -eq 0) {
            for ($index = $lines.Count - 1; $index -ge 0; $index--) {
                $alert = $lines[$index] | ConvertFrom-Json
                if (
                    $alert.location -eq "syscheck" -and
                    $alert.syscheck.event -eq $EventType -and
                    $alert.syscheck.path -eq "/opt/logmanthan-labs/lab04/monitored/$FileName"
                ) {
                    return $alert
                }
            }
        }
        Start-Sleep -Seconds 3
    }
    throw "Manager did not report FIM event '$EventType' for $FileName."
}

$status = Wait-ForAgentActive
docker exec $agent test -s /var/ossec/etc/client.keys
if ($LASTEXITCODE -ne 0) {
    throw "The persistent reference-agent enrollment key is missing."
}
$configLines = @(docker exec $agent cat /var/ossec/etc/ossec.conf)
$config = $configLines -join "`n"
if ($config -notmatch '<directories check_all="yes" realtime="yes">/opt/logmanthan-labs/lab04/monitored</directories>') {
    throw "The effective agent configuration does not enable Lab 4 real-time, check-all FIM."
}
$baselineBefore = Assert-BaselineAndRealtime

$operations = @()
$events = @()
$createdName = "lab04-$RunId-created.txt"
$created = Invoke-Lab04Operation "create" $createdName "Lab 4 controlled creation $RunId`n"
$operations += $created
$events += Wait-ForManagerEvent $createdName "added"

$modifyName = "lab04-$RunId-modify.txt"
$seedModified = Invoke-Lab04Operation "create" $modifyName "Original controlled content $RunId`n"
$operations += $seedModified
$events += Wait-ForManagerEvent $modifyName "added"
$modified = Invoke-Lab04Operation "modify" $modifyName "Modified controlled content $RunId`nSecond harmless line.`n"
$operations += $modified
$events += Wait-ForManagerEvent $modifyName "modified"

$deleteName = "lab04-$RunId-delete.txt"
$seedDeleted = Invoke-Lab04Operation "create" $deleteName "Disposable deletion target $RunId`n"
$operations += $seedDeleted
$events += Wait-ForManagerEvent $deleteName "added"
$deleted = Invoke-Lab04Operation "delete" $deleteName
$operations += $deleted
$events += Wait-ForManagerEvent $deleteName "deleted"

$permissionName = "lab04-$RunId-permissions.txt"
$seedPermission = Invoke-Lab04Operation "create" $permissionName "Harmless permissions target $RunId`n"
$operations += $seedPermission
$events += Wait-ForManagerEvent $permissionName "added"
$permissionChange = Invoke-Lab04Operation "permissions" $permissionName
$operations += $permissionChange
$events += Wait-ForManagerEvent $permissionName "modified"

$ownerName = "lab04-$RunId-owner.txt"
$seedOwner = Invoke-Lab04Operation "create" $ownerName "Harmless ownership target $RunId`n"
$operations += $seedOwner
$events += Wait-ForManagerEvent $ownerName "added"
$ownerChange = Invoke-Lab04Operation "ownership" $ownerName
$operations += $ownerChange
$events += Wait-ForManagerEvent $ownerName "modified"

$baselineStartCount = Get-FimScanStartCount
docker compose --env-file $envFile -f $compose restart wazuh.agent
if ($LASTEXITCODE -ne 0) {
    throw "Could not restart the reference agent for FIM persistence validation."
}
& (Join-Path $root "scripts\health.ps1")
$agent = docker compose --env-file $envFile -f $compose ps -q wazuh.agent
$manager = docker compose --env-file $envFile -f $compose ps -q wazuh.manager
$statusAfterRestart = Wait-ForAgentActive
$baselineAfterRestart = Assert-BaselineAndRealtime
$baselineStartCountAfterRestart = Get-FimScanStartCount
if ($baselineStartCountAfterRestart -le $baselineStartCount) {
    throw "FIM did not run a new baseline scan after agent restart."
}

$restartName = "lab04-$RunId-restart.txt"
$restartCreate = Invoke-Lab04Operation "create" $restartName "Lab 4 realtime persistence check $RunId`n"
$operations += $restartCreate
$events += Wait-ForManagerEvent $restartName "added"

$captureLines = @(
    docker exec $manager /var/ossec/framework/python/bin/python3 /lab-scripts/lab04_capture.py --run-id $RunId
)
if ($LASTEXITCODE -ne 0) {
    throw "Manager and Indexer FIM capture failed."
}
$capture = ($captureLines -join [Environment]::NewLine) | ConvertFrom-Json
$managerEvents = @($capture.manager_alerts)
$indexedEvents = @($capture.indexed_alerts)
if ($managerEvents.Count -ne 10 -or $indexedEvents.Count -ne 10) {
    throw "Expected 10 FIM events in each store; found $($managerEvents.Count) Manager and $($indexedEvents.Count) Indexer events."
}
$eventCounts = @($managerEvents | Group-Object { $_.syscheck.event })
if (
    @($eventCounts | Where-Object { $_.Name -eq "added" }).Count -ne 1 -or
    @($eventCounts | Where-Object { $_.Name -eq "added" -and $_.Count -eq 6 }).Count -ne 1 -or
    @($eventCounts | Where-Object { $_.Name -eq "modified" -and $_.Count -eq 3 }).Count -ne 1 -or
    @($eventCounts | Where-Object { $_.Name -eq "deleted" -and $_.Count -eq 1 }).Count -ne 1
) {
    throw "Unexpected FIM event mix in the Manager capture."
}

function Find-CapturedEvent {
    param([string]$FileName, [string]$EventType)
    $event = $managerEvents | Where-Object {
        $_.syscheck.path.EndsWith("/$FileName") -and $_.syscheck.event -eq $EventType
    } | Select-Object -First 1
    if (-not $event) {
        throw "Captured alert is missing $EventType for $FileName."
    }
    return $event
}

$modifiedAlert = Find-CapturedEvent $modifyName "modified"
$permissionAlert = Find-CapturedEvent $permissionName "modified"
$ownerAlert = Find-CapturedEvent $ownerName "modified"
$createdAlert = Find-CapturedEvent $createdName "added"
$deletedAlert = Find-CapturedEvent $deleteName "deleted"
if (
    $modifiedAlert.syscheck.sha256_before -cne $modified.before.sha256 -or
    $modifiedAlert.syscheck.sha256_after -cne $modified.after.sha256 -or
    [long]$modifiedAlert.syscheck.size_before -ne $modified.before.size_bytes -or
    [long]$modifiedAlert.syscheck.size_after -ne $modified.after.size_bytes -or
    $permissionAlert.syscheck.perm_before -cne $permissionChange.before.permissions -or
    $permissionAlert.syscheck.perm_after -cne $permissionChange.after.permissions -or
    $ownerAlert.syscheck.uid_before -cne [string]$ownerChange.before.uid -or
    $ownerAlert.syscheck.uid_after -cne [string]$ownerChange.after.uid -or
    $ownerAlert.syscheck.gid_before -cne [string]$ownerChange.before.gid -or
    $ownerAlert.syscheck.gid_after -cne [string]$ownerChange.after.gid -or
    $createdAlert.syscheck.sha256_after -cne $created.after.sha256
) {
    throw "Independent file metadata does not match the Wazuh FIM alert fields."
}
foreach ($alert in $managerEvents) {
    if (-not $alert.rule.id -or $null -eq $alert.rule.level -or -not $alert.syscheck.path) {
        throw "A captured FIM alert is missing its actual rule, severity, or path."
    }
}

$evidence = [ordered]@{
    schema_version = "1.0"
    capture_kind = "verified_wazuh_fim_manager_and_indexer_alerts"
    provenance = "Actual controlled file operations on the Wazuh 4.14.11 reference agent."
    captured_at = [DateTime]::UtcNow.ToString("o")
    wazuh_version = "4.14.11"
    run_id = $RunId
    agent = $managerEvents[0].agent
    configuration = @{
        path = "/opt/logmanthan-labs/lab04/monitored"
        check_all = @("size", "permissions", "owner", "group", "md5", "sha1", "sha256")
        real_time = $true
        scheduled_scan_seconds = 43200
        who_data = $false
        who_data_limitation = "auditctl is absent and the reference agent is not privileged; syscheck realtime and metadata checks were verified."
    }
    baseline = @{
        completed_before_operations = $true
        restarted_agent_baseline_completed = $baselineStartCountAfterRestart -gt $baselineStartCount
        initial_log_evidence = $baselineBefore
        restarted_log_evidence = $baselineAfterRestart
        active_status_after_restart = $statusAfterRestart
    }
    operations = $operations
    manager_alerts = $managerEvents
    indexed_alerts = $indexedEvents
}
$labDirectory = Join-Path $root "04-File-Integrity-Monitoring\validation"
$evidencePath = Join-Path $labDirectory "verified-fim-alerts.json"
$indexEvidencePath = Join-Path $labDirectory "verified-indexed-alerts.json"
$evidence | ConvertTo-Json -Depth 20 | Set-Content -Path $evidencePath -Encoding UTF8
@{
    schema_version = "1.0"
    capture_kind = "verified_wazuh_fim_indexer_alerts"
    provenance = "Actual indexed Wazuh 4.14.11 alerts; agent IP omitted."
    captured_at = $evidence.captured_at
    run_id = $RunId
    indexed_alerts = $indexedEvents
} | ConvertTo-Json -Depth 20 | Set-Content -Path $indexEvidencePath -Encoding UTF8
Write-Output "Verified 10 actual FIM events in Manager and Indexer for run $RunId."
Write-Output "Rules and severities are captured from Wazuh output; no rule IDs were assumed."
Write-Output "Evidence: $evidencePath"
