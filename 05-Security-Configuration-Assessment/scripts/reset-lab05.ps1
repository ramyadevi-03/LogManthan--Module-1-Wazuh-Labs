$ErrorActionPreference = "Stop"
& (Join-Path $PSScriptRoot "generate-lab05-event.ps1") -State initial
if ($LASTEXITCODE -ne 0) {
    throw "Lab 5 initial training state could not be restored and rescanned."
}
Write-Output "Restored only the dedicated Lab 5 configuration volume to its initial training state. Alert history and other labs were not removed."
