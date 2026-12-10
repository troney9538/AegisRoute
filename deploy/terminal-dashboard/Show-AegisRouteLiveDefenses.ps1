[CmdletBinding()]
param(
    [ValidatePattern('\A(?-i:[a-f0-9]{12})\z')]
    [string]$ProofTag = '361dfb7731ed',
    [switch]$RunHttpProof
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

$SshOptions = @('-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','UpdateHostKeys=no',
    '-o','ConnectTimeout=6','-o','ConnectionAttempts=1','-o','ServerAliveInterval=5',
    '-o','ServerAliveCountMax=2','-o','ForwardAgent=no','-o','ClearAllForwardings=yes')

$DefenseReceiptStart = @'
set -euo pipefail
umask 077
tag=$1
[[ "$tag" =~ ^[a-f0-9]{12}$ && "$EUID" -eq 0 ]]
receipt=$(mktemp /run/.aegisroute-paper-defense.XXXXXX)
trap 'rm -f -- "$receipt"' EXIT
printf 'PAPER_DEFENSE_AUDIT tag=%s\n' "$tag" >"$receipt"
chmod 0644 "$receipt"
exec 3>>"$receipt"
mv -Tf -- "$receipt" /run/aegisroute-paper-defense.log
result=0
/usr/bin/bash -s <<'PAPER_DEFENSE_WORKER' | tee /dev/stderr | awk '
    /^(PAPER_DEFENSE_(KOLEV_|EVANS_)|TELEMETRY_PERMISSION_RESULT )/ {print; fflush()}
' >&3 || result=$?
'@

$DefenseReceiptEnd = @'
PAPER_DEFENSE_WORKER
printf 'PAPER_DEFENSE_AUDIT_EXIT code=%s\n' "$result" >&3
exit "$result"
'@

function Invoke-LiveCheck([string]$Target, [string]$Script, [string[]]$Arguments, [switch]$Root, [switch]$PublishDefense) {
    if ($PublishDefense) {
        $Script = @($DefenseReceiptStart, $Script, $DefenseReceiptEnd) -join "`n"
        $Arguments = @($ProofTag)
    }
    $Encoded = [Convert]::ToBase64String(
        [Text.Encoding]::UTF8.GetBytes($Script.Replace([string][char]13, '') + "`n")
    )
    $Tty = if ($Root) { '-tt' } else { '-T' }
    $Runner = if ($Root) { 'sudo /usr/bin/bash -s --' } else { '/usr/bin/bash -s --' }
    $Command = "printf '%s' '$Encoded' | /usr/bin/base64 -d | $Runner $($Arguments -join ' ')"
    & ssh $Tty @SshOptions $Target $Command
    if ($LASTEXITCODE -ne 0) { throw "Live check stopped on $Target with exit $LASTEXITCODE." }
}

$ServerCheck = @'
set -euo pipefail
export PATH=/usr/sbin:/usr/bin LC_ALL=C
[[ "$(hostname -s)" = aegisroute-server && "$(id -u)" = 0 ]]
for unit in controller.service policy.service health-intake.service health-refresh.timer; do
    systemctl is-active --quiet "aegisroute-native-live-$unit"
done
authorization=$(/usr/bin/python3 -I - <<'PY'
from contextlib import closing
from pathlib import Path
import sqlite3

database = Path('/var/lib/aegis-control/native-trust-publication/authorization.db')
with closing(sqlite3.connect(database.as_uri() + '?mode=ro', uri=True, timeout=3)) as connection:
    connection.execute('PRAGMA query_only=ON')
    connection.execute('BEGIN')
    generation = connection.execute('SELECT generation FROM native_authorization_identity WHERE id=1').fetchone()
    roles = connection.execute('SELECT role, allowed, expires_at FROM native_authorization').fetchall()

expected = {role: (0, 0) for role in ('client', 'edge', 'exit', 'http_return')}
if generation is None or not isinstance(generation[0], bytes) or len(generation[0]) != 8:
    raise SystemExit('Cannot verify the live authorization inventory generation')
if len(roles) != 4 or {role: (allowed, expiry) for role, allowed, expiry in roles} != expected:
    raise SystemExit('Expected all four live authorization roles to be DENY')
print(int.from_bytes(generation[0], 'big'))
PY
)
status=$(timeout 8s runuser -u aegis-control -- /usr/bin/python3 -I - <<'PY'
import socket

with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
    channel.settimeout(4)
    channel.connect('/run/aegisroute-native-live-routes-v1/controller-inputs.sock')
    channel.sendall(b'\x03')
    channel.shutdown(socket.SHUT_WR)
    with channel.makefile('rb') as response:
        print(response.read(512).decode('ascii').strip())
PY
)
if [[ ! "$status" =~ ^code=0\ generation=([1-9][0-9]*)\ health=([0-9]+)\ eligible3=([01])\ eligible4=([01])\ credentials_issued=[0-9]+$ ]]; then
    printf '%s\n' 'Controller returned an unexpected status receipt' >&2
    exit 1
fi
[[ "${BASH_REMATCH[1]}" = "$authorization" ]]
printf 'CURRENT_ROUTE_HEALTH generation=%s healthy_relays=%s eligible_three_hop=%s eligible_four_hop=%s\n' \
    "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}" "${BASH_REMATCH[4]}"
printf 'CURRENT_AUTHORIZATION generation=%s denied_roles=4\n' "$authorization"

# A Policy decision query evaluates a route without requesting circuit credentials.
timeout 12s runuser -u aegis-control -- /usr/bin/python3 -I - <<'PY'
import os
import socket
import struct

policy_socket = '/run/aegisroute-native-live-routes-v1/policy.sock'
header = b'AGPR\x02\x01'
approved = 0
duplicate_domain = 3
peer_format = '3i'
cases = (
    ('three_distinct_domains', ('A1-STAGED', 'B1-STAGED', 'C1'), approved),
    ('four_distinct_domains', ('A1-STAGED', 'B1-STAGED', 'C1', 'D1'), approved),
    ('duplicate_domain', ('A1-STAGED', 'A2-STAGED', 'C1'), duplicate_domain),
)
for name, relays, decision in cases:
    request = b'AGP2\x02\x01' + bytes((len(relays), 0))
    request += b''.join(relay.encode('ascii').ljust(32, b'\x00') for relay in relays)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as channel:
        channel.settimeout(3)
        channel.connect(policy_socket)
        peer = channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize(peer_format))
        if struct.unpack(peer_format, peer)[1] != os.geteuid():
            raise SystemExit('Unexpected UID on the live Policy socket')
        channel.sendall(request)
        channel.shutdown(socket.SHUT_WR)
        with channel.makefile('rb') as response:
            observed = response.read(9)
    if observed != header + bytes((decision, 0)):
        print(f'PAPER_DEFENSE_EVANS_ROUTE_POLICY_REVIEW case={name}', flush=True)
        raise SystemExit(f'Live route policy returned an unexpected decision for {name}')
print('PAPER_DEFENSE_EVANS_ROUTE_POLICY_PASS approved_hop_counts=3,4 duplicate_domain=denied')
PY

# Audit the telemetry paths visible to two live relay service accounts.
# Bash file tests inspect metadata and access permissions only.
audit_relay_telemetry_permissions() {
    local relay report
    if [[ "$(hostname -s)" != aegisroute-server || "$EUID" -ne 0 ]]; then
        printf '%s\n' 'Telemetry permission audit requires the AegisRoute server root context' >&2
        return 1
    fi

    for relay in C1 D1; do
        if report=$(timeout 8s /usr/bin/podman --remote=false exec -i --user 986:985 "aegis-native-${relay,,}" \
            /usr/bin/bash --noprofile --norc -s -- "$relay" 2>/dev/null <<'TELEMETRY_CHECK'
set -euo pipefail
[[ "$EUID" -eq 986 && "$(id -g)" = 985 ]]
relay=$1
shopt -s nullglob

rapl_visible=0
rapl_readable=0
for path in /sys/class/powercap/*/energy_uj; do
    [[ -f "$path" ]] || continue
    rapl_visible=$((rapl_visible + 1))
    if [[ -r "$path" ]]; then
        rapl_readable=$((rapl_readable + 1))
    fi
done

msr_visible=0
msr_readable=0
for path in /dev/cpu/[0-9]*/msr; do
    [[ -c "$path" ]] || continue
    msr_visible=$((msr_visible + 1))
    if [[ -r "$path" ]]; then
        msr_readable=$((msr_readable + 1))
    fi
done

if (( rapl_readable + msr_readable > 0 )); then
    result=REVIEW
elif (( rapl_visible + msr_visible == 0 )); then
    result=UNAVAILABLE
else
    result=RESTRICTED
fi

printf 'TELEMETRY_PERMISSION_RESULT relay=%s uid=986 gid=985 status=%s rapl_paths=%d rapl_readable=%d msr_paths=%d msr_readable=%d scope=visible_permission_metadata\n' \
    "$relay" "$result" "$rapl_visible" "$rapl_readable" "$msr_visible" "$msr_readable"
TELEMETRY_CHECK
        ); then
            printf '%s\n' "$report"
        else
            printf 'TELEMETRY_PERMISSION_RESULT relay=%s status=UNAVAILABLE reason=container_audit_failed scope=visible_permission_metadata\n' "$relay"
        fi
    done
}

audit_relay_telemetry_permissions
'@

$DestinationCheck = @'
set -euo pipefail
export PATH=/usr/sbin:/usr/bin LC_ALL=C
[[ "$(hostname -s)" = aegisroute-destination && "$(id -u)" = 0 ]]
systemctl is-active --quiet aegisroute-http-proof-app.service
listeners=$(ss -Hltn 'sport = :18080' | awk '{print $4}')
[[ "$listeners" = '127.0.0.1:18080' ]]
digest=$(curl --proto '=http' --noproxy '*' --fail --silent --show-error --connect-timeout 3 --max-time 5 \
    http://127.0.0.1:18080/proof | sha256sum)
digest=${digest%% *}
[[ "$digest" = 296a6720e16944a4d412254481a938f743cb908b9ad0c59a255056c3ecb92c5a ]]
printf 'CURRENT_HTTP_EXPOSURE listener=%s scope=destination_loopback sha256=%s\n' "$listeners" "$digest"
if ! status=$(curl --proto '=http' --noproxy '*' --silent --show-error --connect-timeout 3 --max-time 5 \
    --output /dev/null --write-out '%{http_code}' http://127.0.0.1:18080/server-status); then
    printf 'PAPER_DEFENSE_KOLEV_STATUS_ROUTE_UNAVAILABLE scope=destination_loopback\n'
    exit 1
fi
if [[ "$status" != 403 && "$status" != 404 ]]; then
    printf 'PAPER_DEFENSE_KOLEV_STATUS_ROUTE_REVIEW status=%s scope=destination_loopback\n' "$status"
    exit 1
fi
printf 'PAPER_DEFENSE_KOLEV_STATUS_ROUTE_PASS status=%s scope=destination_loopback\n' "$status"
'@

$ReadReceipt = @'
set -euo pipefail
export PATH=/usr/sbin:/usr/bin LC_ALL=C
role=$1
tag=$2
[[ "$role" = client || "$role" = destination ]]
[[ "$tag" =~ ^[a-f0-9]{12}$ && "$(hostname -s)" = "aegisroute-$role" ]]
/usr/bin/python3 -I - "$role" "$tag" <<'PY'
from pathlib import Path
import re
import stat
import sys

role, tag = sys.argv[1:]
digest = '296a6720e16944a4d412254481a938f743cb908b9ad0c59a255056c3ecb92c5a'
log = Path(f'/run/aegis-http-proof-{tag}/run.log')
try:
    metadata = log.lstat()
except FileNotFoundError:
    raise SystemExit('Retained proof is unavailable. Run the protected HTTP check and pass its tag.')
if (log.resolve() != log or metadata.st_uid != 0 or metadata.st_mode & 0o022
        or not stat.S_ISREG(metadata.st_mode) or metadata.st_size > 65536):
    raise SystemExit('Retained proof log did not meet the expected ownership and size checks')
lines = log.read_text(encoding='utf-8').splitlines()
direction = 'outbound' if role == 'client' else 'return'
marker = re.compile(rf'CROSS_VM_CLIENT_SENT direction={direction} hops=([34]) session=rns-[a-f0-9]{{32}}')
hops = [match.group(1) for line in lines if (match := marker.fullmatch(line))]
relay_name = r'(?:[AB][1-3]-STAGED|[CD][1-3])'
route_marker = re.compile(rf'HTTP_SIGNED_ROUTE_SELECTED role={role} entry_port=[0-9]+ '
                          rf'relays=({relay_name}(?:,{relay_name}){{2,3}})')
routes = [match.group(1).split(',') for line in lines if (match := route_marker.fullmatch(line))]
hybrid = sum(re.fullmatch(r'[A-D][1-3](?:-STAGED)?: hybrid circuit [0-9]+ confirmed', line) is not None for line in lines)
required = {f'HTTP_ENDPOINT_CLEANUP role={role} exit=0', f'HTTP_ENDPOINT_WORKER_EXIT role={role} exit=0'}
if role == 'client':
    required.add(f'HTTP_GEN3_CLIENT_PASS tag={tag} bytes=2240 sha256={digest}')
else:
    required.update({f'HTTP_GEN3_DESTINATION_PASS tag={tag}',
                     f'HTTP_GEN3_APP_SOURCE_PASS tag={tag} peer=127.0.0.1 evidence=journal'})
if len(hops) != 1 or int(hops[0]) != hybrid or not required.issubset(lines):
    raise SystemExit(f'Retained {role} receipt is missing the required pass markers')
if len(routes) != 1 or len(routes[0]) != hybrid or len({relay[0] for relay in routes[0]}) != hybrid:
    raise SystemExit(f'Retained {role} receipt lacks a signed route with distinct primary domains')
print(f'RECORDED_PROTECTED_ROUTE tag={tag} direction={direction} hops={hops[0]} hybrid_confirmations={hybrid}')
print(f'PAPER_DEFENSE_EVANS_ROUTE_RECEIPT_PASS tag={tag} direction={direction} distinct_domains={hybrid}')
if role == 'destination':
    print(f'RECORDED_HTTP_APP_SOURCE tag={tag} peer=127.0.0.1 evidence=journal')
PY
'@

if ($RunHttpProof) {
    if (!$PSBoundParameters.ContainsKey('ProofTag')) {
        $ProofTag = [Guid]::NewGuid().ToString('N').Substring(0, 12)
    }
    Write-Host '=== New protected HTTP transaction ==='
    & (Join-Path $PSScriptRoot 'Run-AegisRouteProtectedHttp.ps1') -ProofTag $ProofTag
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

Write-Host '=== Status-page exposure on destination loopback ==='
Invoke-LiveCheck 'troney@192.168.1.189' $DestinationCheck @() -Root -PublishDefense
Write-Host '=== Relay-domain policy and power telemetry access audit ==='
Invoke-LiveCheck 'troney@10.50.0.10' $ServerCheck @() -Root -PublishDefense
$EvidenceLabel = if ($RunHttpProof) { 'New' } else { 'Previously recorded' }
Write-Host "=== $EvidenceLabel protected HTTP transaction evidence $ProofTag ==="
Invoke-LiveCheck 'troney@192.168.1.187' $ReadReceipt @('client',$ProofTag)
Invoke-LiveCheck 'troney@192.168.1.189' $ReadReceipt @('destination',$ProofTag)
Write-Host 'LIVE_DEFENSE_VIEW_PASS current=listener,app_integrity,route_health,authorization recorded=hop_counts,hybrid,app_source'
