[CmdletBinding()]
param([switch]$PreflightOnly)

$ErrorActionPreference = 'Stop'
$installer = Join-Path $PSScriptRoot 'terminal-dashboard\Install-AegisRouteDashboards.ps1'
& $installer -Role server -VerifyPrimaryRuntime -PreflightOnly:$PreflightOnly
exit $LASTEXITCODE
