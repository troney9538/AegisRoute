[CmdletBinding()]
param(
    [ValidatePattern('\A(?-i:[a-f0-9]{12})\z')]
    [string]$ProofTag = [Guid]::NewGuid().ToString('N').Substring(0, 12)
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$Tag = $ProofTag
$SshOptions = @('-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','UpdateHostKeys=no',
    '-o','ConnectTimeout=6','-o','ConnectionAttempts=1','-o','ServerAliveInterval=5',
    '-o','ServerAliveCountMax=2','-o','ForwardAgent=no','-o','ClearAllForwardings=yes')

function Invoke-LabScript([string]$Login, [string]$Script, [switch]$Interactive) {
    $Bytes = [Text.Encoding]::UTF8.GetBytes($Script.Replace([string][char]13, '') + "`n")
    $Encoded = [Convert]::ToBase64String($Bytes)
    $Tty = if ($Interactive) { '-tt' } else { '-T' }
    & ssh $Tty @SshOptions $Login "printf '%s' '$Encoded' | /usr/bin/base64 -d | /usr/bin/bash -s -- '$Tag'"
    if ($LASTEXITCODE -ne 0) { throw "Ordinary SFTP step on $Login exited $LASTEXITCODE." }
}

$CheckServer = @'
set -euo pipefail
[[ "$(hostname -s)" = aegisroute-server ]]
listeners=$(ss -Hln4t | awk '{print $4}')
if ! grep -Fxq '10.51.0.1:17222' <<<"$listeners" || ! grep -Fxq '10.52.0.1:17223' <<<"$listeners"; then
    printf '%s\n' 'Ordinary entry or exit listener is unavailable.' >&2
    exit 1
fi
units=$(systemctl list-units --type=service --state=active,activating,deactivating --no-legend --no-pager \
    'aegis-sftp-window-*.service' 'aegis-http-window-*.service')
if [[ -n "$units" ]]; then
    printf '%s\n' 'A protected proof window is active. Finish it before running ordinary SFTP.' >&2
    exit 1
fi
'@

$CheckDestination = @'
set -euo pipefail
tag=$1
[[ "$(hostname -s)" = aegisroute-destination && "$(id -un)" = troney && "$tag" =~ ^[a-f0-9]{12}$ ]]
upload="/home/troney/aegis-sftp-ordinary-$tag.bin"
[[ ! -e "$upload" && ! -L "$upload" ]]
'@

$RunClient = @'
set -euo pipefail
tag=$1
[[ "$(hostname -s)" = aegisroute-client && "$(id -un)" = troney && "$tag" =~ ^[a-f0-9]{12}$ ]]
sudo -v
sudo -n /usr/bin/bash -s -- "$tag" <<'ROOT'
set -euo pipefail
umask 077
tag=$1
receipt=$(mktemp /run/.aegisroute-ordinary-sftp.XXXXXX)
trap 'rm -f -- "$receipt"' EXIT
chmod 0644 "$receipt"
exec 3>>"$receipt"
emit() { printf '%s\n' "$1"; printf '%s\n' "$1" >&3; }
emit "ORDINARY_SFTP_RUN tag=$tag"
mv -Tf -- "$receipt" /run/aegisroute-ordinary-sftp.log
trap 'code=$?; emit "ORDINARY_SFTP_EXIT code=$code"' EXIT

require_selector_off() {
    local tables listeners units
    tables=$(nft list tables)
    listeners=$(ss -Hln4t 'sport = :17222' | awk '{print $4}')
    units=$(systemctl list-units --type=service --state=active,activating,deactivating --no-legend --no-pager \
        'aegis-sftp-proof-*.service')
    if grep -Eq '^table ip aegis_sftp_live_' <<<"$tables" || [[ -n "$listeners" || -n "$units" ]]; then
        printf '%s\n' 'Client selector is active or the local SFTP proof port is occupied.' >&2
        return 1
    fi
    systemctl is-active --quiet aegis-native-boundary.service
}

require_selector_off
route=$(ip -4 -o route get 10.51.0.1 from 10.51.0.10)
if [[ " $route " != *' dev eth0 '* ]]; then
    printf '%s\n' 'Ordinary SFTP entry does not route over the client lab interface.' >&2
    exit 1
fi
emit 'ORDINARY_SFTP_PATH_READY source=10.51.0.10 entry=10.51.0.1:17222'

runuser -u troney -- /usr/bin/bash -s -- "$tag" 3>&- <<'CLIENT'
set -euo pipefail
umask 077
tag=$1
input=/home/troney/aegis-sftp-acceptance.e9kQ4C/payload.bin
known_hosts=/home/troney/.ssh/aegis-sftp-off-known_hosts
hash=dbcdddaef42df16c7f85c0261890645f2a19946259e2a2dececcf9dcf9494307
test -f "$input" && test "$(stat -c '%s' "$input")" = 4194304
printf '%s  %s\n' "$hash" "$input" | sha256sum --status -c -
if [[ ! -f "$known_hosts" || -L "$known_hosts" ]] ||
    ! ssh-keygen -F '[10.51.0.1]:17222' -f "$known_hosts" >/dev/null; then
    printf '%s\n' 'The pinned ordinary SFTP host key is unavailable.' >&2
    exit 1
fi

work=$(mktemp -d "/home/troney/.aegis-ordinary-$tag.XXXXXX")
trap 'rm -f -- "$work/download.bin"; rmdir -- "$work"' EXIT
upload="/home/troney/aegis-sftp-ordinary-$tag.bin"
download="$work/download.bin"
# Explicit BatchMode=no comes first so login can prompt while -b makes commands fail on errors.
LC_ALL=C timeout --foreground 60s sftp -F /dev/null -P 17222 \
    -oBatchMode=no -oBindAddress=10.51.0.10 -oHostKeyAlgorithms=ssh-ed25519 \
    -oStrictHostKeyChecking=yes -oUpdateHostKeys=no -oUserKnownHostsFile="$known_hosts" \
    -oGlobalKnownHostsFile=/dev/null -oConnectTimeout=10 -oConnectionAttempts=1 \
    -oControlMaster=no -oControlPath=none -oIdentityAgent=none -oForwardAgent=no \
    -oClearAllForwardings=yes -b - troney@10.51.0.1 <<SFTP_COMMANDS
put $input $upload
get $upload $download
rm $upload
bye
SFTP_COMMANDS
test "$(stat -c '%s' "$download")" = 4194304
printf '%s  %s\n' "$hash" "$download" | sha256sum --status -c -
CLIENT

require_selector_off
emit 'ORDINARY_SFTP_HASH_PASS bytes=4194304 sha256=dbcdddaef42df16c7f85c0261890645f2a19946259e2a2dececcf9dcf9494307'
ROOT
'@

$CleanupDestination = @'
set -euo pipefail
tag=$1
[[ "$(hostname -s)" = aegisroute-destination && "$(id -un)" = troney && "$tag" =~ ^[a-f0-9]{12}$ ]]
upload="/home/troney/aegis-sftp-ordinary-$tag.bin"
if [[ -e "$upload" || -L "$upload" ]]; then
    [[ -f "$upload" && ! -L "$upload" && -O "$upload" && "$(stat -c '%h' "$upload")" = 1 ]]
    rm -f -- "$upload"
fi
[[ ! -e "$upload" && ! -L "$upload" ]]
'@

Write-Host "=== Ordinary SFTP from the client VM | $Tag ==="
Invoke-LabScript 'troney@10.50.0.10' $CheckServer
Invoke-LabScript 'troney@192.168.1.189' $CheckDestination
try {
    Invoke-LabScript 'troney@192.168.1.187' $RunClient -Interactive
} finally {
    Invoke-LabScript 'troney@192.168.1.189' $CleanupDestination
}
Write-Host "ORDINARY_SFTP_RESULT tag=$Tag transfer_verified=True cleanup_verified=True"
