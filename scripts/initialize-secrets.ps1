$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$envFile = Join-Path $root ".env"

if (Test-Path $envFile) {
    throw ".env already exists. It was not overwritten."
}

$generator = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try {
    $values = @{}
    foreach ($name in @("WAZUH_INDEXER_PASSWORD", "WAZUH_DASHBOARD_PASSWORD", "WAZUH_API_PASSWORD")) {
        do {
            $bytes = New-Object byte[] 32
            $generator.GetBytes($bytes)
            $value = [BitConverter]::ToString($bytes).Replace("-", "").ToLowerInvariant()
        } while ($values.Values -contains $value)
        $values[$name] = $value
    }
}
finally {
    $generator.Dispose()
}

$content = @(
    "# Generated locally. Keep this file private and out of version control."
    "WAZUH_INDEXER_PASSWORD=$($values['WAZUH_INDEXER_PASSWORD'])"
    "WAZUH_DASHBOARD_PASSWORD=$($values['WAZUH_DASHBOARD_PASSWORD'])"
    "WAZUH_API_PASSWORD=$($values['WAZUH_API_PASSWORD'])"
) -join "`n"
[IO.File]::WriteAllText($envFile, $content + "`n", (New-Object System.Text.UTF8Encoding($false)))

$currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$aclOutput = & icacls.exe $envFile /inheritance:r /grant:r "*${currentSid}:(F)" "*S-1-5-18:(F)" "*S-1-5-32-544:(F)"
if ($LASTEXITCODE -ne 0) {
    Remove-Item -LiteralPath $envFile -Force
    throw "Could not restrict .env permissions. No secret file was retained. $($aclOutput -join ' ')"
}
Write-Output "Generated unique credentials in .env and restricted access to the current user, SYSTEM, and local Administrators."
