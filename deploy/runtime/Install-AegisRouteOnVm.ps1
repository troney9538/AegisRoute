<#
.SYNOPSIS
Builds and installs AegisRoute on an SSH-accessible Linux VM from Windows.

.PARAMETER Config
Absolute path of the deployment configuration directory on the Linux VM.
Provision the directory on the VM before installation. Configuration and
key files in that directory are read on the VM and are never uploaded by
this launcher. Omitting this option installs the runtime binaries.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$Target,
    [Parameter(Mandatory)]
    [ValidateSet('server', 'client', 'destination')]
    [string]$Role,
    [ValidateRange(1, 64)]
    [int]$Jobs,
    [switch]$EnableReadiness,
    [ValidateNotNullOrEmpty()]
    [string]$Config
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

$Revision = 'b1b6626fb62e8b5b958611fff40243878315f7ca'
$Upstream = 'https://github.com/troney9538/AegisRoute.git'
$ReleaseRef = 'refs/heads/milestone/primary-generation-three-in-progress'
$SshOptions = @(
    '-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','UpdateHostKeys=no',
    '-o','ConnectTimeout=10','-o','ConnectionAttempts=1',
    '-o','ServerAliveInterval=15','-o','ServerAliveCountMax=3',
    '-o','ForwardAgent=no','-o','ClearAllForwardings=yes',
    '-o','ControlMaster=no','-o','ControlPath=none','-o','PermitLocalCommand=no'
)

$Role = $Role.ToLowerInvariant()
$ConfigureRuntime = $PSBoundParameters.ContainsKey('Config')
if ($EnableReadiness -and $Role -eq 'server') {
    throw '-EnableReadiness is available only for an endpoint role.'
}
if ($ConfigureRuntime -and $Config -cnotmatch '\A/(?:[^/\x00-\x1f\x7f]+/)*[^/\x00-\x1f\x7f]+/?\z') {
    throw '-Config must be an absolute directory path on the Linux VM.'
}

if ($Target -cnotmatch '\A([a-zA-Z_][a-zA-Z0-9_.-]*)@([^@\s]+)\z') {
    throw 'Use -Target user@hostname or user@IP.'
}
$Login = $Matches[1]
$Address = $Matches[2]
if ($Address -match ':') {
    if ($Address.StartsWith('[') -and $Address.EndsWith(']')) {
        $Address = $Address.Substring(1, $Address.Length - 2)
    }
    $ParsedAddress = $null
    if ($Address -cnotmatch '\A[0-9a-fA-F:.]+\z' -or
        ![Net.IPAddress]::TryParse($Address, [ref]$ParsedAddress) -or
        $ParsedAddress.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetworkV6) {
        throw 'The target IPv6 address is invalid.'
    }
    $SshTarget = "$Login@$Address"
    $ScpTarget = "$Login@[$Address]"
} else {
    if ($Address -cnotmatch '\A[a-zA-Z0-9][a-zA-Z0-9.-]*\z') {
        throw 'The target hostname or IPv4 address is invalid.'
    }
    $SshTarget = "$Login@$Address"
    $ScpTarget = $SshTarget
}

$InstallerFiles = @('install_runtime.py', 'endpoint_setup.py')
if ($ConfigureRuntime) {
    $InstallerFiles += 'provision_runtime.py'
} else {
    Write-Host 'Runtime-only installation. Supply -Config with a deployment directory on the Linux VM to provision services.'
}
$InstallerScripts = @(foreach ($Name in $InstallerFiles) {
    Join-Path $PSScriptRoot $Name
})
foreach ($Path in $InstallerScripts) {
    $File = Get-Item -LiteralPath $Path
    if ($File.PSIsContainer -or ($File.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Expected a regular installer file at $Path."
    }
}

function Invoke-AegisGit([string[]]$Arguments) {
    & git @Arguments
    if ($LASTEXITCODE -ne 0) { throw "Git exited $LASTEXITCODE while fetching or archiving the pinned AegisRoute release." }
}

function ConvertTo-AegisRemoteCommand([string]$Script) {
    $Text = $Script.Replace("`r`n", "`n") + "`n"
    $Encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Text))
    "printf '%s' '$Encoded' | base64 -d | bash"
}

function ConvertTo-AegisShellArgument([string]$Value) {
    "'" + $Value.Replace("'", "'\''") + "'"
}

$LocalStage = Join-Path ([IO.Path]::GetTempPath()) ('aegisroute-vm-install-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $LocalStage | Out-Null
$SourceRepo = Join-Path $LocalStage 'source'
$Archive = Join-Path $LocalStage 'aegisroute-source.tar.gz'
Write-Host "AEGISROUTE_LOCAL_STAGE path=$LocalStage"
Invoke-AegisGit -Arguments @('init','--quiet','--',$SourceRepo)
Invoke-AegisGit -Arguments @('-C',$SourceRepo,'remote','add','origin',$Upstream)
Invoke-AegisGit -Arguments @('-C',$SourceRepo,'fetch','--no-tags','--no-recurse-submodules','--depth=1','origin',$ReleaseRef)
$Fetched = @(Invoke-AegisGit -Arguments @('-C',$SourceRepo,'rev-parse','--verify','FETCH_HEAD^{commit}'))
if ($Fetched.Count -ne 1 -or $Fetched[0].Trim() -cne $Revision) {
    throw "The release reference no longer resolves to the expected commit $Revision."
}
Invoke-AegisGit -Arguments @('-C',$SourceRepo,'archive','--format=tar.gz',"--output=$Archive",$Revision)

$Payload = @($Archive) + $InstallerScripts
$Hashes = [ordered]@{}
foreach ($Path in $Payload) {
    $Hashes[[IO.Path]::GetFileName($Path)] = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}
$ArchiveHash = $Hashes['aegisroute-source.tar.gz']
Write-Host "AEGISROUTE_SOURCE commit=$Revision sha256=$ArchiveHash"

$Prepare = @'
set -eu
umask 077
test "$(id -u)" != 0 || { printf '%s\n' 'Connect with a non-root sudo-capable account.' >&2; exit 1; }
home=$(cd -- "$HOME" && pwd -P)
stage=$(mktemp -d "$home/.aegisroute-runtime.XXXXXXXXXXXX")
printf 'AEGISROUTE_REMOTE_STAGE=%s\n' "$stage"
'@
$Result = @(& ssh -T @SshOptions $SshTarget (ConvertTo-AegisRemoteCommand $Prepare))
if ($LASTEXITCODE -ne 0) { throw "Could not prepare a staging directory on $SshTarget." }
$ReportedStage = @($Result | Where-Object { $_ -cmatch '\AAEGISROUTE_REMOTE_STAGE=/(?:[a-zA-Z0-9_.-]+/)*\.aegisroute-runtime\.[a-zA-Z0-9]{12}\z' })
if ($ReportedStage.Count -ne 1) { throw 'The VM did not return one usable staging path.' }
$RemoteStage = $ReportedStage[0].Substring('AEGISROUTE_REMOTE_STAGE='.Length)
Write-Host "AEGISROUTE_REMOTE_STAGE target=$SshTarget path=$RemoteStage"
& scp @SshOptions @Payload "${ScpTarget}:$RemoteStage/"
if ($LASTEXITCODE -ne 0) { throw "Upload failed. The staging directory remains at $SshTarget`:$RemoteStage." }

$Manifest = ($Hashes.GetEnumerator() | ForEach-Object { "$($_.Value)  $($_.Key)" }) -join "`n"
$PayloadNames = $Hashes.Keys -join ' '
$InstallArguments = "--role $Role --archive '$RemoteStage/aegisroute-source.tar.gz' --sha256 $ArchiveHash"
if ($PSBoundParameters.ContainsKey('Jobs')) { $InstallArguments += " --jobs $Jobs" }
if ($EnableReadiness) { $InstallArguments += ' --enable-readiness' }
if ($ConfigureRuntime) {
    $InstallArguments += ' --config ' + (ConvertTo-AegisShellArgument $Config)
}
$Run = @"
set -euo pipefail
cd -- '$RemoteStage'
for file in $PayloadNames; do
    test -f "`$file" && test ! -L "`$file" || exit 1
done
sha256sum --check --strict <<'AEGISROUTE_UPLOAD_SHA256'
$Manifest
AEGISROUTE_UPLOAD_SHA256
exec python3 ./install_runtime.py $InstallArguments </dev/tty
"@
& ssh -tt @SshOptions $SshTarget (ConvertTo-AegisRemoteCommand $Run)
$InstallExitCode = $LASTEXITCODE
Write-Host "AEGISROUTE_INSTALL_EXIT role=$Role code=$InstallExitCode stage=$RemoteStage"
exit $InstallExitCode
