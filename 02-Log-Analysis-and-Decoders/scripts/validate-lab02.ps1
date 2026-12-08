param(
    [switch]$RequireIndexedAlert
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$compose = Join-Path $root "infrastructure\docker-compose.yml"
$envFile = Join-Path $root ".env"
& (Join-Path $root "scripts\health.ps1")

$manager = docker compose --env-file $envFile -f $compose ps -q wazuh.manager
if ($LASTEXITCODE -ne 0 -or -not $manager) {
    throw "The Wazuh manager is not running."
}
docker exec $manager /var/ossec/bin/wazuh-analysisd -t | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Wazuh manager configuration validation failed."
}

$captureLines = @(docker exec $manager /var/ossec/framework/python/bin/python3 /lab-scripts/lab02_logtest_capture.py --input /lab02/sample-data/sample-logs.json)
if ($LASTEXITCODE -ne 0) {
    throw "Native Wazuh Logtest validation failed."
}
$capture = ($captureLines -join [Environment]::NewLine) | ConvertFrom-Json
$expected = @{
    "linux-auth" = @{ decoder = "sshd"; rule = "5710"; alert = $true }
    "system-service" = @{ decoder = "sudo"; rule = "5403"; alert = $true }
    "systemd-service" = @{ decoder = "systemd"; rule = "40700"; alert = $false }
    "web-access" = @{ decoder = "web-accesslog"; rule = "31101"; alert = $true }
    "custom-app" = @{ decoder = "lm_lab02_custom_app_fields"; rule = "100210"; alert = $true }
    "custom-malformed" = @{ decoder = "lm_lab02_custom_app"; rule = $null; alert = $false }
    "custom-wrong-program" = @{ decoder = $null; rule = "1002"; alert = $false }
}
$requiredFields = @{
    "linux-auth" = @("srcip", "srcuser")
    "system-service" = @("srcuser", "dstuser", "command", "pwd", "tty")
    "web-access" = @("id", "protocol", "srcip", "url")
    "custom-app" = @("srcuser", "srcip", "app", "action", "status")
}
foreach ($sample in $capture.samples) {
    $actual = if ($null -eq $sample.decoder) { $null } else { $sample.decoder.name }
    $expectedSample = $expected[$sample.sample_id]
    $rule = if ($null -eq $sample.rule) { $null } else { [string]$sample.rule.id }
    if (
        $null -eq $expectedSample -or
        $expectedSample.decoder -cne $actual -or
        $expectedSample.rule -cne $rule -or
        $expectedSample.alert -ne [bool]$sample.alert_generated
    ) {
        throw "$($sample.sample_id): unexpected decoder, rule, or alert result."
    }
    foreach ($field in $requiredFields[$sample.sample_id]) {
        if (-not $sample.decoder.PSObject.Properties[$field]) {
            throw "$($sample.sample_id): decoder output is missing field '$field'."
        }
    }
}
if ($capture.samples.Count -ne $expected.Count -or $capture.wazuh_version -notmatch "4\.14\.11") {
    throw "Unexpected Lab 2 capture count or Wazuh version."
}
$malformed = $capture.samples | Where-Object { $_.sample_id -eq "custom-malformed" }
if ($malformed.decoder.PSObject.Properties.Name -contains "srcip" -or $malformed.decoder.PSObject.Properties.Name -contains "srcuser") {
    throw "Malformed custom input unexpectedly emitted child-decoder fields."
}
Write-Output "Native Wazuh Logtest validated $($capture.samples.Count) cases on $($capture.wazuh_version)."

if ($RequireIndexedAlert) {
    $indexLines = @(docker exec $manager /var/ossec/framework/python/bin/python3 /lab-scripts/lab02_indexer_check.py)
    if ($LASTEXITCODE -ne 0) {
        throw "The indexed custom alert check failed."
    }
    $indexResult = ($indexLines -join [Environment]::NewLine) | ConvertFrom-Json
    Write-Output "Indexed alert verified: rule $($indexResult.rule.id), decoder $($indexResult.decoder.name), agent $($indexResult.agent.name)."
}
