$ErrorActionPreference = "Stop"
& (Join-Path $PSScriptRoot "generate-lab05-event.ps1") -State remediated
if ($LASTEXITCODE -ne 0) {
    throw "Lab 5 configuration remediation or rescan failed."
}
