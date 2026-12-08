$ErrorActionPreference = "Stop"
& (Join-Path $PSScriptRoot "generate-lab06-event.ps1") -State vulnerable
if ($LASTEXITCODE -ne 0) {
    throw "Lab 6 vulnerable-state reset failed."
}
Write-Output "Restored only the isolated Lab 6 endpoint to the controlled vulnerable package state."
