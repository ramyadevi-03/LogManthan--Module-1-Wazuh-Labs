param(
    [int]$WaitSeconds = 240
)

$ErrorActionPreference = "Stop"
if ($WaitSeconds -lt 1) {
    throw "WaitSeconds must be positive."
}
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$compose = Join-Path $root "infrastructure\docker-compose.yml"
$envFile = Join-Path $root ".env"
$labDirectory = Join-Path $root "05-Security-Configuration-Assessment\validation"

& (Join-Path $root "scripts\health.ps1")
if ($LASTEXITCODE -ne 0) {
    throw "Wazuh services must be healthy before Lab 5 validation."
}

& (Join-Path $PSScriptRoot "generate-lab05-event.ps1") -State initial
if ($LASTEXITCODE -ne 0) {
    throw "Initial Lab 5 scan failed."
}
$manager = docker compose --env-file $envFile -f $compose ps -q wazuh.manager
$initialLines = @(
    docker exec $manager /var/ossec/framework/python/bin/python3 /lab-scripts/lab05_capture.py `
        --phase initial --expected-state initial --wait-seconds $WaitSeconds
)
if ($LASTEXITCODE -ne 0) {
    throw "Authenticated Wazuh API capture of initial SCA results failed."
}
$initial = ($initialLines -join [Environment]::NewLine) | ConvertFrom-Json
if (
    $initial.policy_id -cne "logmanthan_lab05_sca_v1" -or
    $initial.agent_id -cne "001" -or
    $initial.check_counts.total -ne 10 -or
    $initial.check_counts.failed -lt 1
) {
    throw "Initial API results do not contain the expected actual Lab 5 policy assessment."
}

& (Join-Path $PSScriptRoot "remediate-lab05.ps1")
if ($LASTEXITCODE -ne 0) {
    throw "Lab 5 remediation/rescan failed."
}
$manager = docker compose --env-file $envFile -f $compose ps -q wazuh.manager
$postLines = @(
    docker exec $manager /var/ossec/framework/python/bin/python3 /lab-scripts/lab05_capture.py `
        --phase remediated --expected-state remediated --wait-seconds $WaitSeconds
)
if ($LASTEXITCODE -ne 0) {
    throw "Authenticated Wazuh API capture of remediated SCA results failed."
}
$post = ($postLines -join [Environment]::NewLine) | ConvertFrom-Json
if (
    $post.policy_id -cne "logmanthan_lab05_sca_v1" -or
    $post.check_counts.total -ne 10 -or
    $post.check_counts.failed -ne 0 -or
    $post.check_counts.passed -ne 10
) {
    throw "The actual post-remediation scan did not pass all ten Lab 5 checks."
}

$initialChecks = @{}
foreach ($check in $initial.checks) {
    $initialChecks[[string]$check.id] = $check
}
$transitions = @()
foreach ($check in $post.checks) {
    $id = [string]$check.id
    if ($initialChecks.ContainsKey($id) -and $initialChecks[$id].result -ne $check.result) {
        $transitions += [ordered]@{
            check_id = $id
            title = $check.title
            before = $initialChecks[$id].result
            after = $check.result
            remediation = $check.remediation
        }
    }
}
$initialScore = [double]$initial.summary.score
$postScore = [double]$post.summary.score
$report = [ordered]@{
    schema_version = "1.0"
    capture_kind = "verified_wazuh_sca_before_after"
    provenance = "Actual Wazuh API SCA results for controlled Lab 5 fixtures."
    captured_at = [DateTime]::UtcNow.ToString("o")
    wazuh_version = "4.14.11"
    agent_id = "001"
    policy_id = "logmanthan_lab05_sca_v1"
    policy_name = $post.policy_name
    initial_capture = "verified-initial-assessment.json"
    post_capture = "verified-post-remediation-assessment.json"
    initial_score = $initialScore
    post_remediation_score = $postScore
    score_improvement_percentage_points = $postScore - $initialScore
    remediated_check_count = $transitions.Count
    remaining_failed_checks = $post.check_counts.failed
    transitions = $transitions
    indexed_alerts = @{
        initial = $initial.indexed_alert_count
        remediated = $post.indexed_alert_count
        note = "SCA indexed alerts are status-change history; current state is from the authenticated Wazuh API."
    }
}

$initial | ConvertTo-Json -Depth 30 | Set-Content -Path (Join-Path $labDirectory "verified-initial-assessment.json") -Encoding UTF8
$post | ConvertTo-Json -Depth 30 | Set-Content -Path (Join-Path $labDirectory "verified-post-remediation-assessment.json") -Encoding UTF8
$report | ConvertTo-Json -Depth 30 | Set-Content -Path (Join-Path $labDirectory "verified-sca-comparison.json") -Encoding UTF8
@{
    schema_version = "1.0"
    capture_kind = "verified_wazuh_sca_indexer_alerts"
    provenance = "Actual indexed SCA alerts queried during Lab 5 validation."
    captured_at = $report.captured_at
    initial_alerts = $initial.indexed_sca_alerts
    post_remediation_alerts = $post.indexed_sca_alerts
} | ConvertTo-Json -Depth 30 | Set-Content -Path (Join-Path $labDirectory "verified-sca-alerts.json") -Encoding UTF8

Write-Output "Initial: $($initial.check_counts.passed) passed, $($initial.check_counts.failed) failed, $($initial.check_counts.not_applicable) not applicable; score $initialScore%."
Write-Output "Remediated: $($post.check_counts.passed) passed, $($post.check_counts.failed) failed, $($post.check_counts.not_applicable) not applicable; score $postScore%."
Write-Output "Failed-to-passed transitions: $($transitions.Count). Indexed SCA alert counts: initial=$($initial.indexed_alert_count), remediated=$($post.indexed_alert_count)."
Write-Output "Evidence saved under $labDirectory."
