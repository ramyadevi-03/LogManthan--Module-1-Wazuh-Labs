param(
    [switch]$EnableLab06
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$compose = Join-Path $root "infrastructure\docker-compose.yml"
$envFile = Join-Path $root ".env"
$certCompose = Join-Path $root "infrastructure\wazuh-manager\generate-indexer-certs.yml"
$configDir = Join-Path $root "infrastructure\wazuh-manager\config"
$certDir = Join-Path $configDir "wazuh_indexer_ssl_certs"
$usersTemplate = Join-Path $configDir "wazuh_indexer\internal_users.yml"
$usersRuntime = Join-Path $configDir "wazuh_indexer\internal_users.runtime.yml"
$dashboardTemplate = Join-Path $configDir "wazuh_dashboard\wazuh.yml"
$dashboardRuntime = Join-Path $configDir "wazuh_dashboard\wazuh.runtime.yml"

if (-not (Test-Path $envFile)) {
    throw "Missing .env. Copy .env.example to .env and configure strong secrets first."
}
$secrets = @{}
foreach ($line in Get-Content $envFile) {
    if ($line -match '^\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$') {
        $secrets[$Matches[1]] = $Matches[2].Trim().Trim('"').Trim("'")
    }
}
foreach ($name in @("WAZUH_INDEXER_PASSWORD", "WAZUH_DASHBOARD_PASSWORD", "WAZUH_API_PASSWORD")) {
    if (-not $secrets.ContainsKey($name) -or $secrets[$name] -notmatch '^[A-Fa-f0-9]{32,64}$') {
        throw "$name must be 32-64 hexadecimal characters in .env; use a unique random value."
    }
    [Environment]::SetEnvironmentVariable($name, $secrets[$name], "Process")
}
$distinctPasswords = @(@($secrets["WAZUH_INDEXER_PASSWORD"], $secrets["WAZUH_DASHBOARD_PASSWORD"], $secrets["WAZUH_API_PASSWORD"]) | Sort-Object -Unique)
if ($distinctPasswords.Count -ne 3) {
    throw "Indexer, dashboard, and API passwords must be different."
}
docker info | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw "Docker engine is unavailable. Start Docker Desktop's Linux engine and retry."
}
$requiredCertificates = @(
    "root-ca.pem", "root-ca-manager.pem", "wazuh.manager.pem", "wazuh.manager-key.pem",
    "wazuh.indexer.pem", "wazuh.indexer-key.pem", "wazuh.dashboard.pem",
    "wazuh.dashboard-key.pem", "admin.pem", "admin-key.pem"
)
$missingCertificates = @($requiredCertificates | Where-Object { -not (Test-Path (Join-Path $certDir $_)) })
if ($missingCertificates.Count -gt 0) {
    docker compose --env-file $envFile -f $certCompose run --rm generator
    if ($LASTEXITCODE -ne 0) {
        throw "Wazuh TLS certificate generation failed."
    }
    $missingCertificates = @($requiredCertificates | Where-Object { -not (Test-Path (Join-Path $certDir $_)) })
    if ($missingCertificates.Count -gt 0) {
        throw "Certificate generation did not produce: $($missingCertificates -join ', ')"
    }
}
$adminHash = docker run --rm --env-file $envFile --env OPENSEARCH_JAVA_HOME=/usr/share/wazuh-indexer/jdk --entrypoint bash wazuh/wazuh-indexer:4.14.11 -lc '/usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -p "$WAZUH_INDEXER_PASSWORD"'
if ($LASTEXITCODE -ne 0 -or -not $adminHash) {
    throw "Could not generate the Wazuh indexer administrator password hash."
}
$dashboardHash = docker run --rm --env-file $envFile --env OPENSEARCH_JAVA_HOME=/usr/share/wazuh-indexer/jdk --entrypoint bash wazuh/wazuh-indexer:4.14.11 -lc '/usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -p "$WAZUH_DASHBOARD_PASSWORD"'
if ($LASTEXITCODE -ne 0 -or -not $dashboardHash) {
    throw "Could not generate the Wazuh dashboard service password hash."
}
$userConfig = [IO.File]::ReadAllText($usersTemplate)
$userConfig = $userConfig.Replace("__GENERATE_ADMIN_HASH__", $adminHash.Trim())
$userConfig = $userConfig.Replace("__GENERATE_DASHBOARD_HASH__", $dashboardHash.Trim())
[IO.File]::WriteAllText($usersRuntime, $userConfig)
$dashboardConfig = [IO.File]::ReadAllText($dashboardTemplate)
$dashboardConfig = $dashboardConfig.Replace("__WAZUH_API_PASSWORD__", $secrets["WAZUH_API_PASSWORD"])
[IO.File]::WriteAllText($dashboardRuntime, $dashboardConfig)
if ($EnableLab06) {
    docker compose --env-file $envFile -f $compose --profile lab06 up -d
}
else {
    docker compose --env-file $envFile -f $compose up -d
}
if ($LASTEXITCODE -ne 0) {
    throw "Wazuh Compose startup failed."
}
