param(
    [switch]$RequireLiveAlert,
    [string]$SourceIp,
    [string]$Username,
    [string[]]$NegativeSourceIp = @()
)

$ErrorActionPreference = "Stop"
if ($RequireLiveAlert -and (-not $SourceIp -or -not $Username)) {
    throw "RequireLiveAlert needs both -SourceIp and -Username from the generated sequence."
}

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$compose = Join-Path $root "infrastructure\docker-compose.yml"
$envFile = Join-Path $root ".env"
& (Join-Path $root "scripts\health.ps1")

$manager = docker compose --env-file $envFile -f $compose ps -q wazuh.manager
if ($LASTEXITCODE -ne 0 -or -not $manager) {
    throw "The Wazuh manager is not running."
}
$configOutput = @(& $env:ComSpec /c "docker exec $manager /var/ossec/bin/wazuh-analysisd -t 2>&1")
if ($LASTEXITCODE -ne 0) {
    throw "Wazuh manager rule/configuration validation failed."
}
$warnings = @($configOutput | Where-Object { $_ -match "WARNING" } | Select-Object -Unique)
Write-Output "Wazuh Manager rule/configuration validation passed."
if ($warnings.Count -gt 0) {
    Write-Output "Non-fatal existing ruleset/list warnings: $($warnings.Count) distinct warning(s)."
    $warnings | ForEach-Object { Write-Output $_ }
}

$captureLines = @(docker exec $manager /var/ossec/framework/python/bin/python3 /lab-scripts/lab03_logtest_capture.py --input /lab03/sample-data/rule-test-inputs.json)
if ($LASTEXITCODE -ne 0) {
    throw "Native Wazuh Logtest session validation failed."
}
$capture = ($captureLines -join [Environment]::NewLine) | ConvertFrom-Json
if ($capture.sessions.Count -ne 6 -or $capture.wazuh_version -notmatch "4\.14\.11") {
    throw "Unexpected Lab 3 native capture version or session count."
}

$expected = @{
    "builtin-ssh" = @{ id = "5710"; level = "5"; decoder = "sshd"; alert = $true }
    "builtin-sudo" = @{ id = "5403"; level = "4"; decoder = "sudo"; alert = $true }
    "builtin-systemd" = @{ id = "40700"; level = "0"; decoder = "systemd"; alert = $false }
    "builtin-web" = @{ id = "31101"; level = "5"; decoder = "web-accesslog"; alert = $true }
    "failed-auth" = @{ id = "100311"; level = "5"; decoder = "lm_lab02_custom_app_fields"; alert = $true }
    "access-denied" = @{ id = "100312"; level = "7"; decoder = "lm_lab02_custom_app_fields"; alert = $true }
    "config-change" = @{ id = "100313"; level = "8"; decoder = "lm_lab02_custom_app_fields"; alert = $true }
    "routine-health" = @{ id = "100314"; level = "0"; decoder = "lm_lab02_custom_app_fields"; alert = $false }
    "parent-only" = @{ id = "100310"; level = "0"; decoder = "lm_lab02_custom_app_fields"; alert = $false }
}

foreach ($session in $capture.sessions) {
    foreach ($event in $session.events) {
        $rule = $null
        if ($null -ne $event.rule) {
            $rule = [string]$event.rule.id
        }
        $decoder = $null
        if ($null -ne $event.decoder) {
            $decoder = $event.decoder.name
        }
        if ($expected.ContainsKey($event.event_id)) {
            $item = $expected[$event.event_id]
            if (
                $rule -cne $item.id -or
                [string]$event.rule.level -cne $item.level -or
                $decoder -cne $item.decoder -or
                [bool]$event.alert_generated -ne $item.alert
            ) {
                throw "$($event.event_id): unexpected decoder, rule, severity, or alert outcome."
            }
        }
    }
}

$malformed = $capture.sessions | ForEach-Object { $_.events } | Where-Object { $_.event_id -eq "malformed-custom" }
if (
    $null -eq $malformed -or
    $malformed.decoder.name -cne "lm_lab02_custom_app" -or
    $null -ne $malformed.rule -or
    [bool]$malformed.alert_generated
) {
    throw "Malformed input did not remain at the base decoder without generating a rule alert."
}

$sequenceExpectations = @{
    "frequency-below-threshold" = @{ count = 0; events = 3 }
    "frequency-at-threshold" = @{ count = 1; events = 4 }
    "frequency-different-sources" = @{ count = 0; events = 4 }
    "frequency-outside-timeframe" = @{ count = 0; events = 4 }
}
foreach ($session in $capture.sessions) {
    if ($sequenceExpectations.ContainsKey($session.session_id)) {
        $expectation = $sequenceExpectations[$session.session_id]
        $frequencyHits = @($session.events | Where-Object { $_.rule -and [string]$_.rule.id -eq "100315" })
        if ($session.events.Count -ne $expectation.events -or $frequencyHits.Count -ne $expectation.count) {
            throw "$($session.session_id): expected $($expectation.events) events and $($expectation.count) frequency alerts; observed $($session.events.Count) and $($frequencyHits.Count)."
        }
    }
}

$customFailure = $capture.sessions | ForEach-Object { $_.events } | Where-Object { $_.event_id -eq "failed-auth" }
$expectedFields = @{
    srcuser = "alice"
    srcip = "10.30.0.10"
    app = "lab03-portal"
    action = "login"
    status = "failed"
}
foreach ($field in $expectedFields.Keys) {
    if (
        -not $customFailure.decoder.PSObject.Properties[$field] -or
        $customFailure.decoder.$field -cne $expectedFields[$field]
    ) {
        throw "Custom application decode did not extract the expected '$field' value."
    }
}
$mixed = $capture.sessions | Where-Object { $_.session_id -eq "frequency-different-sources" }
$mixedSourceCounts = @($mixed.events | Group-Object { $_.decoder.srcip })
if ($mixedSourceCounts.Count -ne 2 -or @($mixedSourceCounts | Where-Object { $_.Count -ne 2 }).Count -ne 0) {
    throw "Different-source sequence did not contain two separate two-event sources."
}
$outside = $capture.sessions | Where-Object { $_.session_id -eq "frequency-outside-timeframe" }
if ((@($outside.events | ForEach-Object { [int]$_.delay_before_seconds }) -join ",") -cne "0,21,21,21") {
    throw "Outside-timeframe sequence did not retain the validated real-time delays."
}
Write-Output "Native Wazuh Logtest validated built-in, custom, negative, and frequency cases ($($capture.wazuh_version))."
foreach ($session in $capture.sessions) {
    $frequencyIds = @($session.events | Where-Object { $_.rule -and [string]$_.rule.id -eq "100315" } | ForEach-Object { $_.event_id })
    if ($session.session_id -like "frequency-*") {
        Write-Output "$($session.session_id): $($session.events.Count) events; rule 100315 matches=$($frequencyIds.Count)."
    }
}

if ($RequireLiveAlert) {
    $indexArgs = @(
        $manager,
        "/var/ossec/framework/python/bin/python3",
        "/lab-scripts/lab03_indexer_check.py",
        "--source-ip",
        $SourceIp,
        "--username",
        $Username
    )
    foreach ($address in $NegativeSourceIp) {
        $indexArgs += @("--negative-source-ip", $address)
    }
    $indexLines = @(docker exec @indexArgs)
    if ($LASTEXITCODE -ne 0) {
        throw "Live Manager alerts.json / Indexer validation failed."
    }
    $liveResult = ($indexLines -join [Environment]::NewLine) | ConvertFrom-Json
    Write-Output "Live rule $($liveResult.indexed_alert.rule.id) level $($liveResult.indexed_alert.rule.level) verified in Manager and Indexer for $SourceIp."
}
