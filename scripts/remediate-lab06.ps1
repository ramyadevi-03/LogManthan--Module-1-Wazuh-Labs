$ErrorActionPreference = "Stop"
& (Join-Path $PSScriptRoot "generate-lab06-event.ps1") -State remediated
if ($LASTEXITCODE -ne 0) {
    throw "Lab 6 remediation failed."
}
