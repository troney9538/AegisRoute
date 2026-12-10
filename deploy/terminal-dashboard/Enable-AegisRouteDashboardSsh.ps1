[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

$Addresses = [ordered]@{ client = '192.168.1.187'; server = '10.50.0.10'; destination = '192.168.1.189' }
$Targets = @{ client = @('client', 'server', 'destination'); server = @('client', 'destination') }
$Sources = @{ client = @{ client = '192.168.1.187'; server = '10.50.0.11'; destination = '192.168.1.187' }
              server = @{ client = '192.168.1.185'; destination = '192.168.1.185' } }
$SshOptions = @('-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','UpdateHostKeys=no',
    '-o','ConnectTimeout=6','-o','ConnectionAttempts=1','-o','ForwardAgent=no','-o','ClearAllForwardings=yes',
    '-o','ControlMaster=no','-o','ControlPath=none','-o','PermitLocalCommand=no','-o','ProxyCommand=none','-o','ProxyJump=none')

function Invoke-DashboardVm([string]$Role, [string]$Body) {
    $header = @'
set -euo pipefail
umask 077
[[ "$(hostname -s)" = "aegisroute-$1" && "$(id -un)" = troney && "$HOME" = /home/troney ]]
'@
    $scriptText = ($header + "`n" + $Body + "`n").Replace("`r", '')
    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($scriptText))
    $result = & ssh -T @SshOptions "troney@$($Addresses[$Role])" "printf '%s' '$encoded' | /usr/bin/base64 -d | /usr/bin/bash -s -- $Role"
    if ($LASTEXITCODE -ne 0) { throw "Dashboard SSH setup on $Role stopped with exit $LASTEXITCODE." }
    $result
}

function Read-Ed25519Key($Output, [string]$Description) {
    $line = ($Output -join "`n").Trim()
    if ($line -notmatch '\A(ssh-ed25519 [A-Za-z0-9+/]+={0,2})(?: [^\r\n]*)?\z') {
        throw "Expected one Ed25519 public key for $Description."
    }
    $Matches[1]
}

$HostPins = @{}
foreach ($role in $Addresses.Keys) {
    $HostPins[$role] = Read-Ed25519Key (Invoke-DashboardVm $role 'cat /etc/ssh/ssh_host_ed25519_key.pub') "$role host"
}
Write-Host 'DASHBOARD_TRUSTED_WINDOWS_CONNECTIONS_PASS roles=3'

foreach ($role in @('client','server')) {
    foreach ($target in $Targets[$role]) {
        $v4 = $Addresses[$target]
        $source = $Sources[$role][$target]
        $route = Invoke-DashboardVm $role "ip -4 route get $v4"
        if (($route -join ' ') -notmatch ("\bsrc " + [regex]::Escape($source) + "\b")) {
            throw "Unexpected source for $role to $target. $($route -join ' ')"
        }
        Write-Host "DASHBOARD_SSH_ROUTE_PASS from=$role to=$target source=$source"
    }
}

$PrepareIdentity = @'
install -d -m 0700 -- "$HOME/.ssh"
exec 9>>"$HOME/.ssh/.aegisroute-dashboard.lock"
flock -x 9
key="$HOME/.ssh/aegisroute_dashboard_ed25519"
[[ ! -L "$key" && ! -L "$key.pub" ]]
if [[ ! -e "$key" ]]; then
    [[ ! -e "$key.pub" ]]
    ssh-keygen -q -t ed25519 -N '' -C "aegisroute-dashboard-$1" -f "$key"
fi
[[ -f "$key" && -O "$key" ]]
ssh-keygen -y -P '' -f "$key"
'@

$LoginKeys = @{}
foreach ($role in @('client','server')) {
    $LoginKeys[$role] = Read-Ed25519Key (Invoke-DashboardVm $role $PrepareIdentity) "$role dashboard login"
}

$AddAuthorization = @'
install -d -m 0700 -- "$HOME/.ssh"
exec 9>>"$HOME/.ssh/.aegisroute-dashboard.lock"
flock -x 9
authorized="$HOME/.ssh/authorized_keys"
[[ ! -L "$authorized" && ( ! -e "$authorized" || ( -f "$authorized" && -O "$authorized" ) ) ]]
touch -- "$authorized"
chmod 0600 -- "$authorized"
while IFS= read -r entry; do
    if ! grep -Fxq -- "$entry" "$authorized"; then
        printf '\n%s\n' "$entry" >> "$authorized"
    fi
done <<'DASHBOARD_AUTHORIZED_KEYS'
'@

foreach ($target in $Addresses.Keys) {
    $entries = foreach ($role in @('client','server')) {
        if ($target -in $Targets[$role]) {
            $options = if ($role -eq 'client') { 'restrict,pty' } else { 'restrict' }
            '{0},from="{1}" {2} aegisroute-dashboard-{3}' -f $options, $Sources[$role][$target], $LoginKeys[$role], $role
        }
    }
    Invoke-DashboardVm $target ($AddAuthorization + "`n" + ($entries -join "`n") + "`nDASHBOARD_AUTHORIZED_KEYS")
    Write-Host "DASHBOARD_SSH_AUTHORIZATION_READY role=$target"
}

$ConfigureClient = @'
dir="$HOME/.ssh"
exec 9>>"$dir/.aegisroute-dashboard.lock"
flock -x 9
config="$dir/config"
fragment="$dir/aegisroute_dashboard.conf"
pins="$dir/aegisroute_dashboard_known_hosts"
[[ ! -L "$config" && ! -L "$fragment" && ! -L "$pins" ]]
if [[ -e "$config" ]]; then [[ -f "$config" && -O "$config" ]]; fi
cat > "$pins" <<'DASHBOARD_HOST_KEYS'
'@

$InstallInclude = @'
include='Include ~/.ssh/aegisroute_dashboard.conf'
if [[ ! -f "$config" ]] || ! grep -Fxq -- "$include" "$config"; then
    draft=$(mktemp "$dir/config.dashboard.XXXXXX")
    trap 'rm -f -- "$draft"' EXIT
    {
        printf '%s\n\nHost *\n' "$include"
        if [[ -f "$config" ]]; then cat -- "$config"; fi
    } > "$draft"
    ssh -G -F "$draft" -T troney@192.168.1.187 >/dev/null
    if [[ -f "$config" ]]; then
        backup=$(mktemp "$dir/config.before-dashboard.XXXXXX")
        cp -- "$config" "$backup"
        printf 'DASHBOARD_SSH_CONFIG_BACKUP path=%s\n' "$backup"
    fi
    mv -T -- "$draft" "$config"
fi
'@

foreach ($role in @('client','server')) {
    $pinLines = foreach ($target in $Targets[$role]) { "$($Addresses[$target]) $($HostPins[$target])" }
    $hostList = ($Targets[$role] | ForEach-Object { $Addresses[$_] }) -join ','
    $fragment = @"
cat > "`$fragment" <<'DASHBOARD_SSH_CONFIG'
Match originalhost $hostList user troney
    IdentityFile ~/.ssh/aegisroute_dashboard_ed25519
    IdentitiesOnly yes
    HostKeyAlgorithms ssh-ed25519
    StrictHostKeyChecking yes
    UpdateHostKeys no
    UserKnownHostsFile ~/.ssh/known_hosts ~/.ssh/known_hosts2 ~/.ssh/aegisroute_dashboard_known_hosts
Host *
DASHBOARD_SSH_CONFIG
chmod 0600 -- "`$fragment" "`$pins"
"@
    $body = $ConfigureClient + "`n" + ($pinLines -join "`n") + "`nDASHBOARD_HOST_KEYS`n" + $fragment + "`n" + $InstallInclude
    Invoke-DashboardVm $role $body
    Write-Host "DASHBOARD_SSH_CLIENT_READY role=$role"
}

& (Join-Path $PSScriptRoot 'Install-AegisRouteDashboards.ps1') -PreflightOnly
exit $LASTEXITCODE
