[CmdletBinding()]
param(
    [string]$DashboardSource = $(if (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'dashboard.py')) {
        $PSScriptRoot
    } else {
        Join-Path $PSScriptRoot 'AegisRoute-ccc6806\deploy\terminal-dashboard'
    }),
    [switch]$PreflightOnly,
    [ValidateSet('client','server','destination')]
    [string]$Role,
    [switch]$VerifyPrimaryRuntime
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

$SshOptions = @('-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','UpdateHostKeys=no',
    '-o','ConnectTimeout=6','-o','ConnectionAttempts=1','-o','ServerAliveInterval=5',
    '-o','ServerAliveCountMax=2','-o','ForwardAgent=no','-o','ClearAllForwardings=yes',
    '-o','ControlMaster=no','-o','ControlPath=none','-o','PermitLocalCommand=no',
    '-o','ProxyCommand=none','-o','ProxyJump=none')
$Targets = @{ client = 'troney@192.168.1.187'; server = 'troney@10.50.0.10'; destination = 'troney@192.168.1.189' }
$Roles = if ($Role) { @($Role.ToLowerInvariant()) } else { @('client','server') }
$PrimaryCheck = if ($VerifyPrimaryRuntime) {
    Get-Content -LiteralPath (Join-Path $PSScriptRoot 'check-primary-runtime.sh') -Raw
}
$DashboardFiles = @('dashboard.py', 'dashboard_events.py', 'dashboard_live.py', 'recorded-receipts.json',
    'observe_lab.py', 'verify_endpoint_identity.py')
$ClientFiles = @('Run-AegisRouteOrdinarySftp.ps1', 'Run-AegisRouteProtectedSftp.ps1',
    'Run-AegisRouteProtectedHttp.ps1', 'Show-AegisRouteLiveDefenses.ps1',
    'aegis-http-gen3-endpoint.sh', 'aegis-http-gen3-server.sh')

function Get-EncodedText([string]$Text) {
    [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Text.Replace([string][char]13, '') + "`n"))
}

function Invoke-Lab([string]$Target, [string]$Script, [string]$Arguments) {
    $encoded = Get-EncodedText $Script
    & ssh -T @SshOptions $Target "printf '%s' '$encoded' | /usr/bin/base64 -d | /usr/bin/bash -s -- $Arguments"
    if ($LASTEXITCODE -ne 0) { throw "Dashboard step on $Target exited $LASTEXITCODE." }
}

$Check = @'
set -euo pipefail
role=$1
[[ "$role" = client || "$role" = server || "$role" = destination ]]
[[ "$(hostname -s)" = "aegisroute-$role" && "$(id -un)" = troney ]]
missing=0
if ! /usr/bin/python3 -I -c 'import sys; raise SystemExit(sys.version_info < (3, 10))' 2>/dev/null; then
    printf 'DASHBOARD_PREREQUISITE_MISSING role=%s python3_at_least_3.10\n' "$role"
    missing=1
fi
if [[ "$role" = client ]] && ! command -v pwsh >/dev/null; then
    printf 'DASHBOARD_PREREQUISITE_MISSING role=%s pwsh_for_proof_runners\n' "$role"
    missing=1
fi
# The destination's local display can use endpoint receipts without peer credentials.
if [[ "$role" = destination ]]; then
    :
elif ! command -v ssh >/dev/null; then
    printf 'DASHBOARD_PREREQUISITE_MISSING role=%s OpenSSH_client\n' "$role"
    missing=1
else
    for peer in client server destination; do
        if [[ "$role" = server && "$peer" = server ]]; then continue; fi
        case "$peer" in
            client) address=192.168.1.187 ;;
            server) address=10.50.0.10 ;;
            destination) address=192.168.1.189 ;;
        esac
        # The preflight script arrives over stdin, so the probe must not read it.
        if response=$(timeout 12s ssh -nT -o BatchMode=yes -o StrictHostKeyChecking=yes -o UpdateHostKeys=no \
            -o ConnectTimeout=5 -o ConnectionAttempts=1 -o ForwardAgent=no -o ClearAllForwardings=yes \
            -o ControlMaster=no -o ControlPath=none -o ProxyCommand=none -o ProxyJump=none \
            "troney@$address" 'hostname -s' 2>&1) && [[ "$response" = "aegisroute-$peer" ]]; then
            printf 'DASHBOARD_VM_SSH_READY from=%s to=%s\n' "$role" "$peer"
        else
            printf 'DASHBOARD_PREREQUISITE_MISSING role=%s strict_batch_ssh_to=%s address=%s\n' "$role" "$peer" "$address"
            printf '%s\n' "$response"
            missing=1
        fi
    done
fi
if [[ "$missing" = 0 ]]; then printf 'DASHBOARD_RUNTIME_READY role=%s\n' "$role"; fi
'@

$Stage = @'
set -euo pipefail
umask 077
role=$1
[[ "$role" = client || "$role" = server || "$role" = destination ]]
[[ "$(hostname -s)" = "aegisroute-$role" && "$(id -un)" = troney && "$HOME" = /home/troney ]]
base="$HOME/.local/share"
mkdir -p -- "$base"
mktemp -d "$base/.aegisroute-dashboard-stage.XXXXXX"
'@

$Install = @'
set -euo pipefail
umask 077
role=$1 stage=$2 manifest=$3
[[ "$role" = client || "$role" = server || "$role" = destination ]]
[[ "$(hostname -s)" = "aegisroute-$role" && "$(id -un)" = troney && "$HOME" = /home/troney ]]
base="$HOME/.local/share"
destination="$base/aegisroute-dashboard"
[[ "$stage" =~ ^/home/troney/\.local/share/\.aegisroute-dashboard-stage\.[A-Za-z0-9]{6}$ ]]
[[ -d "$stage" && ! -L "$stage" && -O "$stage" ]]
printf '%s' "$manifest" | /usr/bin/base64 -d | (cd -- "$stage" && sha256sum --strict --quiet -c -)

backup=''
if [[ -e "$destination" || -L "$destination" ]]; then
    [[ -d "$destination" && ! -L "$destination" && -O "$destination" ]]
    backup=$(mktemp -d "$base/.aegisroute-dashboard-backup.XXXXXX")
    mv -T -- "$destination" "$backup/install"
fi
if ! mv -T -- "$stage" "$destination"; then
    if [[ -n "$backup" ]]; then mv -T -- "$backup/install" "$destination"; fi
    exit 1
fi
printf 'DASHBOARD_FILES_INSTALLED role=%s path=%s\n' "$role" "$destination"
if [[ -n "$backup" ]]; then printf 'DASHBOARD_PREVIOUS_FILES role=%s path=%s/install\n' "$role" "$backup"; fi
'@

$DeploymentFailed = $false
$NeedsConfiguration = $false
foreach ($VmRole in $Roles) {
    $Target = $Targets[$VmRole]
    try {
        Write-Host "=== AegisRoute $VmRole dashboard ==="
        if ($VerifyPrimaryRuntime) {
            $runtimeReport = @(Invoke-Lab $Target $PrimaryCheck "'$VmRole'")
            $runtimeReport | Write-Host
            if ($runtimeReport -cnotcontains "AEGIS_PRIMARY_RUNTIME_READY role=$VmRole") {
                throw "Prepared Generation 3 runtime was not verified on $VmRole."
            }
        }
        $report = @(Invoke-Lab $Target $Check "'$VmRole'")
        $report | Write-Host
        $ready = $report -ccontains "DASHBOARD_RUNTIME_READY role=$VmRole"
        if (!$ready) { $NeedsConfiguration = $true }
        if ($PreflightOnly) { continue }

        $paths = @($DashboardFiles | ForEach-Object { Join-Path $DashboardSource $_ })
        if ($VmRole -eq 'client') {
            $paths += @($ClientFiles | ForEach-Object {
                $bundled = Join-Path $DashboardSource $_
                if (Test-Path -LiteralPath $bundled -PathType Leaf) { $bundled }
                else { Join-Path $PSScriptRoot $_ }
            })
        }
        $hashes = foreach ($path in $paths) {
            $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
            "$hash  $(Split-Path -Path $path -Leaf)"
        }
        $manifest = Get-EncodedText ($hashes -join "`n")
        $reply = @(Invoke-Lab $Target $Stage "'$VmRole'")
        if ($reply.Count -ne 1 -or $reply[0] -cnotmatch '\A/home/troney/\.local/share/\.aegisroute-dashboard-stage\.[A-Za-z0-9]{6}\z') {
            throw 'The VM did not return the expected staging directory.'
        }
        $remoteStage = $reply[0]
        & scp @SshOptions @paths "${Target}:$remoteStage/"
        if ($LASTEXITCODE -ne 0) { throw "Upload failed on $Target. Staged directory $remoteStage" }
        Invoke-Lab $Target $Install "'$VmRole' '$remoteStage' '$manifest'"
        if ($ready) {
            $watch = if ($VmRole -eq 'server') { ' --watch 5' } elseif ($VmRole -eq 'destination') { ' --once' } else { '' }
            Write-Host ('On the VM run python3 -B "$HOME/.local/share/aegisroute-dashboard/dashboard.py" --view ' + $VmRole + $watch)
        } else {
            Write-Host 'Files installed. Complete the reported prerequisites before running live tests.'
        }
    } catch {
        $DeploymentFailed = $true
        Write-Host $_.Exception.Message
    }
}
if ($DeploymentFailed) { exit 1 }
if ($NeedsConfiguration) { exit 2 }
exit 0
