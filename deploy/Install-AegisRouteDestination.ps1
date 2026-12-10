[CmdletBinding()]
param([switch]$PreflightOnly)

$ErrorActionPreference = 'Stop'
$installer = Join-Path $PSScriptRoot 'terminal-dashboard\Install-AegisRouteDashboards.ps1'
& $installer -Role destination -VerifyPrimaryRuntime -PreflightOnly:$PreflightOnly
exit $LASTEXITCODE
