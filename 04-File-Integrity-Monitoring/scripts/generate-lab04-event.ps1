param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("create", "modify", "delete", "permissions", "ownership")]
    [string]$Operation,
    [Parameter(Mandatory = $true)]
    [string]$RunId,
    [Parameter(Mandatory = $true)]
    [string]$FileName,
    [string]$Content
)

$ErrorActionPreference = "Stop"
if (($Operation -in @("create", "modify")) -and [string]::IsNullOrEmpty($Content)) {
    throw "$Operation requires non-empty file content."
}
if (($Operation -notin @("create", "modify")) -and $PSBoundParameters.ContainsKey("Content")) {
    throw "$Operation does not accept file content."
}

$root = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
$compose = Join-Path $root "infrastructure\docker-compose.yml"
$envFile = Join-Path $root ".env"
$agent = docker compose --env-file $envFile -f $compose ps -q wazuh.agent
if ($LASTEXITCODE -ne 0 -or -not $agent) {
    throw "The Wazuh reference agent is not running."
}

$arguments = @(
    $agent,
    "python3",
    "/lab04-file-ops.py",
    "--operation",
    $Operation,
    "--run-id",
    $RunId,
    "--file-name",
    $FileName
)
if ($Operation -in @("create", "modify")) {
    $contentBase64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Content))
    $arguments += @("--content-base64", $contentBase64)
}
$resultLines = @(docker exec @arguments)
if ($LASTEXITCODE -ne 0) {
    throw "The controlled Lab 4 '$Operation' operation failed."
}
$result = ($resultLines -join [Environment]::NewLine) | ConvertFrom-Json
if ($result.operation -cne $Operation -or $result.file_name -cne $FileName) {
    throw "The Lab 4 operation returned an unexpected result."
}
Write-Output ($result | ConvertTo-Json -Compress -Depth 10)
