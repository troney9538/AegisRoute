[CmdletBinding()]
param(
    [ValidateSet('Run', 'Arm', 'Transfer', 'Stop')]
    [string]$RunnerAction = 'Run',
    [ValidatePattern('\A(?-i:[a-f0-9]{12})\z')]
    [string]$ProofTag,
    [ValidatePattern('\A[0-9a-f]{64}\z')]
    [string]$CandidateSha256,
    [ValidateRange(1,3)]
    [int]$InventoryGeneration = 1,
    [ValidateSet('Any','PrimaryOnly','ReturnReserve')]
    [string]$ExpectedRoute = 'Any',
    [switch]$VerifyDestinationSource
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

$Server = 'troney@10.50.0.10'
$Client = 'troney@192.168.1.187'
$Destination = 'troney@192.168.1.189'
$CredentialTag = '288e06e06475'
$StagesProof = $RunnerAction -in ('Run', 'Arm')
if ($InventoryGeneration -eq 2 -and (!$CandidateSha256 -or $RunnerAction -ne 'Run')) {
    throw 'Generation 2 requires the staged peer candidate and the full Run action.'
}
if ($InventoryGeneration -eq 3 -and (($StagesProof -and !$CandidateSha256) -or $RunnerAction -eq 'Stop')) {
    throw 'Generation 3 Run and Arm require the staged peer candidate. Use the tag alone to stop.'
}
if ($ExpectedRoute -ne 'Any' -and $RunnerAction -ne 'Run') {
    throw 'Route acceptance applies to the full Run action.'
}
if ($ExpectedRoute -eq 'ReturnReserve' -and $InventoryGeneration -ne 2) {
    throw 'The emergency return route requires generation 2.'
}
if ($VerifyDestinationSource -and ($RunnerAction -ne 'Run' -or $ExpectedRoute -eq 'ReturnReserve')) {
    throw 'Destination source verification requires the full Run action with a primary route.'
}
if ($InventoryGeneration -eq 3 -or ($VerifyDestinationSource -and $InventoryGeneration -eq 2)) {
    $ExpectedRoute = 'PrimaryOnly'
}
$SourceCheck = [int]$VerifyDestinationSource.IsPresent
if ($CandidateSha256) {
    if (!$StagesProof -or ($RunnerAction -eq 'Arm' -and $InventoryGeneration -ne 3)) {
        throw 'Use the staged candidate with the full Run action or Generation 3 Arm.'
    }
    $PeerSelection = $CandidateSha256.ToLowerInvariant()
} else {
    $PeerSelection = 'installed'
}
if ($RunnerAction -eq 'Run') {
    $Tag = if ($ProofTag) { $ProofTag } else { [guid]::NewGuid().ToString('N').Substring(0, 12) }
} else {
    if (!$ProofTag -or $ProofTag -cnotmatch '\A[0-9a-f]{12}\z') {
        throw 'Arm, Transfer and Stop require a twelve-character lowercase hexadecimal proof tag.'
    }
    $Tag = $ProofTag
}
$Run = "/run/aegis-sftp-proof-$Tag"
$SshOptions = @(
    '-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','UpdateHostKeys=no',
    '-o','ConnectTimeout=5','-o','ConnectionAttempts=1','-o','ServerAliveInterval=5',
    '-o','ServerAliveCountMax=2','-o','ForwardAgent=no','-o','ClearAllForwardings=yes'
)
$Prepared = [System.Collections.Generic.List[string]]::new()
$Lab = [ordered]@{ destination = $Destination; client = $Client; server = $Server }

function Send-LabScript($Login, $Script, $Arguments) {
    $Data = [Convert]::ToBase64String(
        [Text.Encoding]::UTF8.GetBytes($Script.Replace("`r`n", "`n") + "`n")
    )
    Write-Host "`n=== Preparing $Login ==="
    & ssh -tt @SshOptions $Login "printf '%s' '$Data' | base64 -d | bash -s -- $Arguments"
    if ($LASTEXITCODE -ne 0) { throw "Preparation failed on $Login (exit $LASTEXITCODE)" }
}

function Invoke-Lab($Login, $Command) {
    & ssh -T @SshOptions $Login $Command
    if ($LASTEXITCODE -ne 0) { throw "Live step failed on $Login (exit $LASTEXITCODE)" }
}

function Wait-LabEvent($Login, $Text, $Seconds) {
    $Polls = $Seconds * 10
    Invoke-Lab $Login "for n in `$(seq 1 $Polls); do if grep -Fq '$Text' '$Run/run.log'; then grep -Fm1 '$Text' '$Run/run.log'; exit 0; fi; if test -e '$Run/end'; then exit 1; fi; sleep .1; done; exit 124"
}

function Confirm-ProofRoute([string]$Role, [int]$Hops, [int]$ExpectedReserves) {
    $Login = $Lab[$Role]
    $MatchesOnEndpoint = @(& ssh -T @SshOptions $Login "grep -F 'HTTP_SIGNED_ROUTE_SELECTED role=$Role ' '$Run/run.log'")
    if ($LASTEXITCODE -ne 0 -or $MatchesOnEndpoint.Count -ne 1) {
        throw "Expected one signed route in the $Role receipt."
    }
    $Line = $MatchesOnEndpoint[0]
    if ($Line -cnotmatch "\AHTTP_SIGNED_ROUTE_SELECTED role=$Role entry_port=([0-9]{5}) relays=([A-Z0-9,-]+)\z") {
        throw "Invalid signed route receipt for $Role."
    }
    $Port = [int]$Matches[1]
    $Relays = @($Matches[2].Split(','))
    $EntryRelays = @(
        'A1-STAGED', 'A2-STAGED', 'A3-STAGED', 'B1-STAGED', 'B2-STAGED', 'B3-STAGED',
        'C1', 'C2', 'C3', 'D1', 'D2', 'D3'
    )
    if ($InventoryGeneration -eq 2) { $EntryRelays += @('E1', 'F1') }
    $EntryIndex = $Port - 17310
    if ($Relays.Count -ne $Hops -or $EntryIndex -lt 0 -or $EntryIndex -ge $EntryRelays.Count -or
        $Relays[0] -cne $EntryRelays[$EntryIndex] -or
        @($Relays | Where-Object { $_ -cnotin $EntryRelays }).Count -ne 0) {
        throw "Signed route differs from the configured relay entries for $Role."
    }
    $Domains = @($Relays | ForEach-Object { $_.Substring(0,1) } | Sort-Object -Unique)
    $ReserveCount = @($Relays | Where-Object { $_ -cin @('E1','F1') }).Count
    if ($Domains.Count -ne $Hops -or $ReserveCount -ne $ExpectedReserves) {
        throw "Signed route does not meet the requested $Role proof conditions."
    }
    Write-Host "PROTECTED_SFTP_ROUTE_PASS role=$Role hops=$Hops reserve_count=$ReserveCount relays=$($Relays -join ',')"
}

function Confirm-DestinationSource {
    $Path = "$Run/destination-source"
    $Command = "test -f '$Path' && test ! -L '$Path' && test `"`$(stat -c '%u:%g:%a' '$Path')`" = 0:0:644 && cat '$Path'"
    $Receipt = @(& ssh -T @SshOptions $Destination $Command)
    if ($LASTEXITCODE -eq 0 -and $Receipt.Count -eq 1) {
        if ($Receipt[0] -ceq "tag=$Tag result=verified") { return 'verified' }
        if ($Receipt[0] -ceq "tag=$Tag result=unexpected-peer") { return 'unexpected-peer' }
    }
    return 'unavailable'
}

function Send-ReadySignal($Login, $Direction) {
    Invoke-Lab $Login "umask 022; printf '%s\n' '$Tag $Direction' > '$Run/control/peer-ready.tmp' && mv '$Run/control/peer-ready.tmp' '$Run/control/peer-ready'"
    Write-Host "PROTECTED_SFTP_READY_RELAYED direction=$Direction"
}

function Invoke-LabScript($Login, $Script, $Arguments) {
    $Data = [Convert]::ToBase64String(
        [Text.Encoding]::UTF8.GetBytes($Script.Replace("`r`n", "`n") + "`n")
    )
    & ssh -T @SshOptions $Login "printf '%s' '$Data' | base64 -d | bash -s -- $Arguments"
}

function Confirm-ArmedGeneration {
    $Check = @'
set -euo pipefail
role=$1 tag=$2
[[ "$role" =~ ^(client|destination|server)$ && "$tag" =~ ^[a-f0-9]{12}$ ]]
test "$(hostname -s)" = "aegisroute-$role"
run="/run/aegis-sftp-proof-$tag"
[[ -d "$run" && ! -L "$run" && "$(stat -c '%u:%a' "$run")" = '0:755' ]]
file="$run/config"
if [[ "$role" = server ]]; then file="$run/generation"; fi
[[ -f "$file" && ! -L "$file" && "$(stat -c '%u:%a:%h' "$file")" = '0:644:1' ]]
mapfile -t record <"$file"
if [[ "$role" = server ]]; then
    [[ "${#record[@]}" = 1 && "${record[0]}" = 3 ]]
else
    [[ "${#record[@]}" = 8 && "${record[0]}" = "$role" && "${record[1]}" = "$tag" && "${record[4]}" = arm &&
       "${record[5]}" =~ ^/usr/local/libexec/aegisroute/aegis-native-sftp-stream-peer-[a-f0-9]{12}$ &&
       "${record[6]}" = /etc/aegisroute/native-entry-maps/generation-3.conf ]]
fi
printf 'PROTECTED_SFTP_ARM_GENERATION_PASS role=%s generation=3\n' "$role"
'@
    foreach ($Role in $Lab.Keys) {
        Invoke-LabScript $Lab[$Role] $Check "'$Role' '$Tag'"
        if ($LASTEXITCODE -ne 0) { throw "Generation 3 armed state could not be verified on $Role." }
    }
}

$SelectorStatus = @'
set -euo pipefail
tag=$1
polls=$2
[[ "$tag" =~ ^[0-9a-f]{12}$ && "$polls" =~ ^[1-9][0-9]?$ ]]
test "$(hostname -s)" = aegisroute-client
run="/run/aegis-sftp-proof-$tag"
state="$run/vpn-state"
for ((i = 0; i < polls; i++)); do
    if [[ -f "$state" && ! -L "$state" ]] &&
       [[ "$(stat -c '%u:%a' "$state")" = 0:644 ]] &&
       read -r verified observed_tag epoch extra <"$state" &&
       [[ "$verified" = VPN_SELECTOR_VERIFIED && "$observed_tag" = "$tag" &&
          "$epoch" =~ ^[1-9][0-9]{8,11}$ && -z "$extra" ]] &&
       [[ -d "$run/control" && ! -e "$run/control/test" && ! -e "$run/control/stop" ]] &&
       systemctl is-active --quiet "aegis-sftp-proof-$tag.service"; then
        now=$(date +%s)
        if (( epoch <= now && now - epoch <= 3 )); then
            printf 'VPN_SELECTOR_VERIFIED %s %s\n' "$tag" "$epoch"
            exit 0
        fi
    fi
    [[ ! -e "$run/end" ]] || exit 1
    sleep .2
done
exit 124
'@

function Wait-LabSelector($Polls) {
    Invoke-LabScript $Client $SelectorStatus "'$Tag' '$Polls'"
    if ($LASTEXITCODE -ne 0) {
        throw "Protected selector is unavailable or expired for tag $Tag."
    }
}

$SignalStop = @'
set -euo pipefail
role=$1 tag=$2
test "$(hostname -s)" = "aegisroute-$role"
[[ "$tag" =~ ^[0-9a-f]{12}$ ]]
run="/run/aegis-sftp-proof-$tag"
if [[ ! -e "$run" && ! -L "$run" ]]; then
    printf 'PROOF_STOP_ABSENT role=%s\n' "$role"
    exit 2
fi
[[ -d "$run" && ! -L "$run" && "$(stat -c '%u:%a' "$run")" = 0:755 ]]
if [[ ! -e "$run/end" ]]; then
    [[ -d "$run/control" && ! -L "$run/control" ]]
    if [[ ! -e "$run/control/stop" ]]; then
        mkdir -m 0755 -- "$run/control/stop"
    fi
    printf 'PROOF_STOP_SIGNALED role=%s\n' "$role"
fi
'@

function Stop-LabProof([string[]]$Roles) {
    $SignalPass = $true
    $Present = [System.Collections.Generic.List[string]]::new()
    foreach ($Role in $Roles) {
        $Login = $Lab[$Role]
        Invoke-LabScript $Login $SignalStop "'$Role' '$Tag'" | Write-Host
        switch ($LASTEXITCODE) {
            0 { $Present.Add($Role) }
            2 { }
            default {
                $SignalPass = $false
                Write-Host "PROOF_STOP_SIGNAL_FAILED role=$Role exit=$LASTEXITCODE"
            }
        }
    }
    foreach ($Role in $Present) {
        $Login = $Lab[$Role]
        Write-Host "`n=== RECEIPT $Login ==="
        $Receipt = @(& ssh -T @SshOptions $Login "for n in `$(seq 1 450); do test ! -e '$Run/end' || break; sleep .1; done; test -f '$Run/run.log' && cat '$Run/run.log'; test -e '$Run/end' && test ! -e '$Run/vpn-state'")
        $ReadResult = $LASTEXITCODE
        $Receipt | Write-Host
        $Expected = if ($Role -eq 'server') { 'LIVE_ALLOW_RESTORED_DENY' }
            else { "ENDPOINT_CLEANUP role=$Role exit=0" }
        if ($ReadResult -ne 0 -or $Expected -cnotin $Receipt) { $SignalPass = $false }
    }
    $Verified = $SignalPass -and $Present.Count -gt 0 -and $Present.Count -eq $Roles.Count
    Write-Host "PROTECTED_SFTP_STOP_RESULT tag=$Tag roles_present=$($Present.Count) cleanup_verified=$Verified"
    return $Verified
}

$EndpointScript = @'
set -euo pipefail
role=$1 tag=$2 credential=$3 action=$4 selection=$5 generation=$6 source_check=$7
test "$(hostname -s)" = "aegisroute-$role"
sudo -v
sudo bash -s -- "$role" "$tag" "$credential" "$action" "$selection" "$generation" "$source_check" <<'ROOT'
set -euo pipefail
role=$1 tag=$2 credential=$3 action=$4 selection=$5 generation=$6 source_check=$7
[[ "$role" = client || "$role" = destination ]]
[[ "$tag" =~ ^[0-9a-f]{12}$ && "$credential" =~ ^[0-9a-f]{12}$ ]]
[[ "$action" = run || "$action" = arm ]]
[[ "$source_check" = 0 || ( "$source_check" = 1 && "$action" = run ) ]]
[[ "$generation" =~ ^[123]$ ]]
run="/run/aegis-sftp-proof-$tag"
stage="/home/troney/aegis-sftp-live-$credential"
evidence="/home/troney/aegis-sftp-proof-$tag"
peer=/usr/local/libexec/aegisroute/aegis-native-sftp-stream-peer-v1
peer_digest=5708c47565656e197f89e6a0ccb3e70b6da6a554b2d2976477174d2c1dfbcf2c
entry_map=installed
if [[ "$selection" != installed ]]; then
    [[ ( "$action" = run || "$generation" = 3 ) && "$selection" =~ ^[0-9a-f]{64}$ ]]
    peer="/usr/local/libexec/aegisroute/aegis-native-sftp-stream-peer-${selection:0:12}"
    peer_digest=$selection
    case "$generation" in
        1) map_digest=3489466f5cb03c5e7c9813cdf2b92fe410043df9d6b07b212411b8d18f11e6ff ;;
        2) map_digest=3ee8fa920423dc89f38e8ed3fbef7cb05a91bce2b3cfb3b56f51d28f2dba65cc ;;
        3) map_digest=91aeb7240855e2ac33c9b8ad26fd22e794c6abe0af7a16aae19a1312d1a8191b ;;
    esac
    entry_map="/etc/aegisroute/native-entry-maps/generation-$generation.conf"
    test -f "$peer" && test ! -L "$peer"
    test "$(stat -c '%u:%g:%a' "$peer")" = '0:0:755'
    test -f "$entry_map" && test ! -L "$entry_map"
    test "$(stat -c '%u:%g:%a' "$entry_map")" = '0:0:644'
    printf '%s  %s\n' "$map_digest" "$entry_map" | sha256sum -c -
else
    [[ "$generation" = 1 ]]
fi
test ! -e "$run"
test -x "$peer" && test -f "$peer" && test ! -L "$peer"
printf '%s  %s\n' "$peer_digest" "$peer" | sha256sum -c -
systemctl is-active --quiet aegis-native-boundary.service
install -d -m 0755 "$run"
install -d -o troney -g "$(id -gn troney)" -m 0755 "$run/control"
install -d -o "aegis-$role" -g "$(id -gn "aegis-$role")" -m 0755 "$run/boundary"
install -d -o troney -g "$(id -gn troney)" -m 0700 "$evidence"
install -m 0644 /dev/null "$run/run.log"
printf '%s\n' "$role" "$tag" "$stage" "$evidence" "$action" "$peer" "$entry_map" "$source_check" >"$run/config"
if [[ "$generation" = 3 && "$action" = arm ]]; then chmod 0644 "$run/config"; fi

if [[ "$role" = destination ]]; then
    spec='user=troney,host=aegisroute-destination,addr=10.52.0.10,laddr=10.52.0.10,lport=22'
    install -m 0600 /dev/null "$run/sshd-policy"
    install -m 0600 /dev/null "$run/sshd-policy.err"
    /usr/sbin/sshd -T -C "$spec" </dev/null >"$run/sshd-policy" 2>"$run/sshd-policy.err" || {
        cat "$run/sshd-policy.err"
        exit 1
    }
    awk '
    {
        key=tolower($1)
        if(key ~ /^(pubkeyauthentication|authorizedkeysfile|authenticationmethods|forcecommand|subsystem)$/) {
            $1=key
            print "SFTP_SSH_POLICY", $0
        }
        if(key=="pubkeyauthentication" && tolower($2) ~ /^(yes|unbound|host-bound)$/) pub=1
        if(key=="authorizedkeysfile")
            for(i=2;i<=NF;i++)
                if($i==".ssh/authorized_keys" || $i=="%h/.ssh/authorized_keys" || $i=="/home/troney/.ssh/authorized_keys") keys=1
        if(key=="authenticationmethods")
            for(i=2;i<=NF;i++) if(tolower($i)=="any" || tolower($i)=="publickey") methods=1
    }
    END {
        printf "DEST_SFTP_POLICY pubkey=%d authorized_keys=%d batch_publickey=%d\n",pub,keys,methods
        exit !(pub && keys && methods)
    }' "$run/sshd-policy"
    ssh-keygen -lf "$stage/proof_ed25519.pub" >/dev/null
    route=$(ip -4 route get 10.52.0.10)
    grep -Fq 'src 10.52.0.10 ' <<<"$route"
    printf 'DESTINATION_SFTP_POLICY_PASS\n'
else
    test -r "$stage/proof_ed25519"
    test -r /home/troney/.ssh/aegis-sftp-off-known_hosts
    printf '%s  %s\n' dbcdddaef42df16c7f85c0261890645f2a19946259e2a2dececcf9dcf9494307 \
        /home/troney/aegis-sftp-acceptance.e9kQ4C/payload.bin | sha256sum -c -
fi

cat >"$run/edit-key.py" <<'PY'
import base64
from hashlib import sha256
import os
import stat
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

mode, stage, tag, *flags = sys.argv[1:]
if flags and (mode != 'add' or flags != ['fingerprint']):
    raise SystemExit('Unexpected proof key options')
path = Path('/home/troney/.ssh/authorized_keys')
public = (Path(stage) / 'proof_ed25519.pub').read_bytes().strip().split()
if len(public) != 3 or public[0] != b'ssh-ed25519':
    raise SystemExit('Unexpected public key format')
fingerprint = None
if flags:
    key_data = base64.b64decode(public[1], validate=True)
    fingerprint = 'SHA256:' + base64.b64encode(sha256(key_data).digest()).rstrip(b'=').decode('ascii')

ssh_info = path.parent.lstat()
info = path.lstat()
if not stat.S_ISDIR(ssh_info.st_mode) or ssh_info.st_uid != os.getuid() or ssh_info.st_mode & 0o022:
    raise SystemExit('Unsafe SSH directory')
if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
    raise SystemExit('Unsafe authorized_keys metadata')

marker = b'aegis-live-sftp-' + tag.encode()
original = path.read_bytes()
rows = original.splitlines(keepends=True)
if mode == 'add':
    if any(public[1] in row.split() for row in rows):
        raise SystemExit('Disposable key is already enrolled')
    expires = (datetime.now(timezone.utc) + timedelta(minutes=4)).strftime('%Y%m%d%H%M%SZ')
    options = f'restrict,from="10.52.0.10",command="internal-sftp",expiry-time="{expires}"'
    line = options.encode() + b' ' + b' '.join(public[:2]) + b' ' + marker + b'\n'
    updated = original + (b'\n' if original and not original.endswith(b'\n') else b'') + line
else:
    updated = b''.join(row for row in rows
        if not (row.strip().endswith(b' ' + marker) and public[1] in row.split()))

if updated != original:
    fd, tmp = tempfile.mkstemp(prefix='.aegis-sftp-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as out:
            os.fchmod(out.fileno(), stat.S_IMODE(info.st_mode))
            out.write(updated)
            out.flush()
            os.fsync(out.fileno())
        if path.read_bytes() != original:
            raise SystemExit('authorized_keys changed during update')
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
if fingerprint is not None:
    print(fingerprint)
PY
chmod 644 "$run/edit-key.py"

cat >"$run/app.sh" <<'APP'
set -euo pipefail
umask 077
stage=$1 evidence=$2 tag=$3
input=/home/troney/aegis-sftp-acceptance.e9kQ4C/payload.bin
upload="/home/troney/aegis-sftp-proof-$tag/upload.bin"
download="$evidence/download.bin"
printf 'put %s %s\nget %s %s\nbye\n' "$input" "$upload" "$upload" "$download" >"$evidence/batch"
LC_ALL=C timeout --foreground 30s sftp -F /dev/null -P 17222 \
    -oBindAddress=10.51.0.10 -oHostKeyAlgorithms=ssh-ed25519 \
    -oStrictHostKeyChecking=yes -oUserKnownHostsFile="$HOME/.ssh/aegis-sftp-off-known_hosts" \
    -oGlobalKnownHostsFile=/dev/null -oConnectTimeout=10 -oConnectionAttempts=1 \
    -oControlPath=none -oBatchMode=yes -oIdentitiesOnly=yes -i "$stage/proof_ed25519" \
    -b "$evidence/batch" troney@10.51.0.1
test "$(stat -c %s "$download")" = 4194304
hash=dbcdddaef42df16c7f85c0261890645f2a19946259e2a2dececcf9dcf9494307
printf '%s  %s\n' "$hash" "$download" | sha256sum -c -
printf 'CLIENT_SFTP_HASH_PASS bytes=4194304 sha256=%s\n' "$hash"
APP
chmod 755 "$run/app.sh"

if [[ "$role" = client && "$action" = arm ]]; then
    cat >"$run/verify-selector.py" <<'PY'
import collections
import json
import sys

table = sys.argv[1]
objects = json.load(sys.stdin)['nftables']
rows = collections.defaultdict(list)
for item in objects:
    ((kind, entry),) = item.items()
    if kind == 'metainfo':
        continue
    if entry.get('family') != 'ip' or entry.get('table', entry.get('name')) != table:
        raise SystemExit('Unexpected selector object')
    rows[kind].append(entry)

if set(rows) != {'table', 'chain', 'counter', 'rule'} or len(rows['table']) != 1:
    raise SystemExit('Unexpected selector table')
if len(rows['counter']) != 2 or {entry['name'] for entry in rows['counter']} != {'redirected', 'wire_guard'}:
    raise SystemExit('Unexpected selector counters')

chains = {
    'select_path': ('nat', 'output', -100, 'accept'),
    'prevent_fallback': ('filter', 'output', 0, 'accept'),
    'before_transmit': ('filter', 'postrouting', 0, 'accept'),
}
actual = {
    entry['name']: (entry['type'], entry['hook'], entry['prio'], entry['policy'])
    for entry in rows['chain']
}
if len(rows['chain']) != len(chains) or actual != chains:
    raise SystemExit('Unexpected selector chains')

def match(protocol, field, value):
    return {'match': {
        'op': '==', 'left': {'payload': {'protocol': protocol, 'field': field}},
        'right': value,
    }}

scope = [match('ip', 'daddr', '10.51.0.1'), match('tcp', 'dport', 17222)]
tcp_dependency = {'match': {'op': '==', 'left': {'meta': {'key': 'l4proto'}}, 'right': 'tcp'}}
actions = {
    'select_path': [{'counter': 'redirected'}, {'dnat': {'addr': '127.0.0.1', 'port': 17222}}],
    'prevent_fallback': [{'reject': {'type': 'tcp reset'}}],
    'before_transmit': [{'counter': 'wire_guard'}, {'drop': None}],
}
if len(rows['rule']) != len(actions):
    raise SystemExit('Unexpected selector rule count')
for rule in rows['rule']:
    chain = rule['chain']
    expected = actions.pop(chain)
    expressions = rule['expr'].copy()
    # nft may retain the explicit TCP dependency and the inferred address family.
    if expressions.count(tcp_dependency) == 1:
        expressions.remove(tcp_dependency)
    # The fallback rule's anonymous counter reports mutable packet and byte counts.
    if chain == 'prevent_fallback' and len(expressions) == len(scope) + len(expected) + 1:
        counter_expr = expressions[len(scope)]
        if isinstance(counter_expr, dict) and counter_expr.keys() == {'counter'}:
            counter = counter_expr['counter']
            if (isinstance(counter, dict) and counter.keys() == {'packets', 'bytes'}
                    and all(type(value) is int and value >= 0 for value in counter.values())):
                expected = [counter_expr, *expected]
    if expected[-1].get('dnat') and expressions and 'dnat' in expressions[-1]:
        translation = expressions[-1]['dnat']
        if translation.get('family') == 'ip':
            translation.pop('family')
    if expressions != scope + expected:
        raise SystemExit(f'Unexpected selector rule in {chain}')
PY
fi

if [[ "$role" = destination && "$source_check" = 1 ]]; then
    cat >"$run/check-source.py" <<'PY'
import sys

fingerprint = sys.argv[1]
expected_source = ["for", "troney", "from", "10.52.0.10", "port"]
verified = False
unexpected = False
for message in sys.stdin:
    fields = message.split()
    if fields[:2] != ["Accepted", "publickey"] or fingerprint not in fields[2:]:
        continue
    if fields[2:7] == expected_source and len(fields) > 7 and fields[7].isdigit():
        verified = True
    else:
        unexpected = True

if unexpected:
    print("unexpected-peer")
elif verified:
    print("verified")
else:
    print("unavailable")
PY
fi

cat >"$run/endpoint.sh" <<'WORKER'
set -euo pipefail
run=$1 mode=$2
mapfile -t cfg <"$run/config"
role=${cfg[0]} tag=${cfg[1]} stage=${cfg[2]} evidence=${cfg[3]} action=${cfg[4]}
table="aegis_sftp_live_$tag"
peer=${cfg[5]} entry_map=${cfg[6]} source_check=${cfg[7]}

if [[ "$mode" = cleanup ]]; then
    rc=0
    rm -f -- "$run/vpn-state" "$run/vpn-state.tmp" || rc=1
    if [[ -e "$run/selector-installed" ]]; then
        nft list counter ip "$table" redirected || true
        nft list counter ip "$table" wire_guard || true
        if nft delete table ip "$table"; then
            printf 'CLIENT_SELECTOR_REMOVED\n'
        else
            rc=1
        fi
    fi
    if [[ -e "$run/key-edit-started" ]]; then
        if runuser -u troney -- python3 "$run/edit-key.py" remove "$stage" "$tag" &&
           restorecon /home/troney/.ssh/authorized_keys; then
            printf 'DESTINATION_PROOF_KEY_REMOVED\n'
        else
            rc=1
        fi
    fi
    if systemctl start aegis-native-boundary.service &&
       systemctl is-active --quiet aegis-native-boundary.service; then
        printf 'BOUNDARY_READINESS_RESTORED role=%s\n' "$role"
    else
        rc=1
    fi
    if [[ "$role" = destination && "$source_check" = 1 ]]; then
        source_result=unavailable
        if [[ -e "$run/key-edit-started" ]] &&
           read -r fp <"$run/source-key-fingerprint" &&
           [[ "$fp" =~ ^SHA256:[A-Za-z0-9+/]{43}$ ]] &&
           since=$(cat "$run/source-start-time") &&
           until=$(date -u '+%F %T.%6N UTC') &&
           observed=$(timeout 4s journalctl --boot --quiet --no-pager --output=cat \
               --since="$since" --until="$until" \
               _EXE=/usr/bin/sshd _EXE=/usr/sbin/sshd \
               _EXE=/usr/libexec/openssh/sshd-session _EXE=/usr/libexec/openssh/sshd-auth |
               /usr/bin/python3 -I "$run/check-source.py" "$fp"); then
            source_result=$observed
        fi
        (umask 022; printf 'tag=%s result=%s\n' "$tag" "$source_result" >"$run/destination-source") || true
    elif [[ -e "$run/key-edit-started" ]]; then
        if fp=$(ssh-keygen -lf "$stage/proof_ed25519.pub" | awk '{print $2}'); then
            timeout 4s journalctl --since "$(cat "$run/start-time")" -t sshd -t sshd-session --no-pager |
                awk -v fp="$fp" 'index($0,fp) && /Accepted publickey/ {
                    for(i=1;i<NF;i++) if($i=="from") print "DESTINATION_SSH_SOURCE=" $(i+1)
                }' || true
        fi
    fi
    printf 'ENDPOINT_CLEANUP role=%s exit=%s\n' "$role" "$rc"
    cp "$run/run.log" "$evidence/live.log"
    chown troney:"$(id -gn troney)" "$evidence/live.log"
    touch "$run/end"
    exit "$rc"
fi

trap 'printf "ENDPOINT_WORKER_EXIT role=%s exit=%s\n" "$role" "$?"' EXIT
if [[ "$role" = destination && "$action" = arm ]]; then
    printf 'SFTP_DESTINATION_ARM_WAITING\n'
fi
for n in {1..1600}; do
    if [[ -e "$run/control/stop" ]]; then exit 1; fi
    if [[ -e "$run/control/go" ]]; then break; fi
    sleep .1
done
test -e "$run/control/go"
date -u '+%Y-%m-%d %H:%M:%S UTC' >"$run/start-time"

if [[ "$role" = destination ]]; then
    if [[ "$source_check" = 1 ]]; then
        (umask 077; date -u '+%F %T.%6N UTC' >"$run/source-start-time")
    fi
    touch "$run/key-edit-started"
    if [[ "$source_check" = 1 ]]; then
        if ! (umask 077; runuser -u troney -- python3 "$run/edit-key.py" add "$stage" "$tag" fingerprint >"$run/source-key-fingerprint"); then
            printf 'DESTINATION_SOURCE_SETUP_FAILED phase=key-enrollment\n'
            exit 1
        fi
    else
        runuser -u troney -- python3 "$run/edit-key.py" add "$stage" "$tag"
    fi
    restorecon /home/troney/.ssh/authorized_keys
    printf 'DESTINATION_PROOF_KEY_ENROLLED\n'
else
    test -z "$(ss -Hln4t 'sport = :17222')"
    if nft list table ip "$table" >/dev/null 2>&1; then exit 1; fi
    nft -f - <<NFT
table ip $table {
    counter redirected {}
    counter wire_guard {}
    chain select_path {
        type nat hook output priority dstnat; policy accept;
        ip daddr 10.51.0.1 tcp dport 17222 counter name redirected dnat to 127.0.0.1:17222
    }
    chain prevent_fallback {
        type filter hook output priority filter; policy accept;
        ip daddr 10.51.0.1 tcp dport 17222 counter reject with tcp reset
    }
    chain before_transmit {
        type filter hook postrouting priority filter; policy accept;
        ip daddr 10.51.0.1 tcp dport 17222 counter name wire_guard drop
    }
}
NFT
    touch "$run/selector-installed"
fi
systemctl stop aegis-native-boundary.service
peer_env=(env -u AEGIS_NATIVE_ENTRY_MAP AEGIS_HTTP_BOUNDARY_READY_FILE="$run/control/peer-ready")
if [[ "$entry_map" != installed ]]; then
    peer_env+=(AEGIS_NATIVE_ENTRY_MAP="$entry_map")
fi
runuser -u "aegis-$role" -- "${peer_env[@]}" \
    "$peer" "$role" "$tag" /etc/aegisroute/http-peer-v2 "$run/boundary/local-ready" &
peer_pid=$!

if [[ "$role" = client ]]; then
    listening=0
    for n in {1..50}; do
        if ss -Hln4t 'sport = :17222' | awk '$4=="127.0.0.1:17222" {found=1} END {exit !found}'; then
            listening=1
            break
        fi
        kill -0 "$peer_pid"
        sleep .1
    done
    test "$listening" = 1
    if [[ "$action" = arm ]]; then
        selector_ready() {
            local listeners candidate
            kill -0 "$peer_pid" || return 1
            listeners=$(ss -Hln4tp 'sport = :17222') || return 1
            for candidate in "$peer_pid" $(ps -o pid= --ppid "$peer_pid"); do
                if [[ "$(readlink "/proc/$candidate/exe")" = "$peer" ]] &&
                   awk -v pid="$candidate" '$4=="127.0.0.1:17222" && index($0, "pid=" pid ",") {
                       found=1
                   } END {exit !found}' <<<"$listeners"; then
                    nft -j list table ip "$table" | python3 "$run/verify-selector.py" "$table"
                    return
                fi
            done
            return 1
        }

        arm_deadline=$((SECONDS + 45))
        while [[ ! -e "$run/control/test" ]]; do
            [[ ! -e "$run/control/stop" ]] || exit 1
            if (( SECONDS >= arm_deadline )); then
                printf 'VPN_SELECTOR_ARM_EXPIRED tag=%s\n' "$tag"
                exit 1
            fi
            selector_ready
            printf 'VPN_SELECTOR_VERIFIED %s %s\n' "$tag" "$(date +%s)" >"$run/vpn-state.tmp"
            chmod 0644 "$run/vpn-state.tmp"
            mv -fT -- "$run/vpn-state.tmp" "$run/vpn-state"
            sleep 1
        done
        rm -f -- "$run/vpn-state"
        if [[ -e "$run/control/stop" ]] || (( SECONDS >= arm_deadline )); then exit 1; fi
        selector_ready
    fi
    runuser -u troney -- bash "$run/app.sh" "$stage" "$evidence" "$tag" &
    app_pid=$!
fi

while kill -0 "$peer_pid" 2>/dev/null; do
    if [[ -e "$run/control/stop" ]]; then exit 1; fi
    sleep .1
done
wait "$peer_pid"
grep -Fq "SFTP_NATIVE_STREAM_COMPLETE role=$role " "$run/run.log"

if [[ "$role" = client ]]; then
    wait "$app_pid"
else
    test "$(stat -c %s "$evidence/upload.bin")" = 4194304
    hash=dbcdddaef42df16c7f85c0261890645f2a19946259e2a2dececcf9dcf9494307
    printf '%s  %s\n' "$hash" "$evidence/upload.bin" | sha256sum -c -
    printf 'DESTINATION_SFTP_HASH_PASS bytes=4194304 sha256=%s\n' "$hash"
fi
printf 'ENDPOINT_TRANSFER_PASS role=%s tag=%s\n' "$role" "$tag"
WORKER

systemd-run --quiet --unit="aegis-sftp-proof-$tag" -p Type=exec \
    -p RuntimeMaxSec=270 -p TimeoutStopSec=35 \
    -p "StandardOutput=append:$run/run.log" -p StandardError=inherit \
    -p "ExecStopPost=/usr/bin/bash $run/endpoint.sh $run cleanup" \
    /usr/bin/bash "$run/endpoint.sh" "$run" run
printf 'ENDPOINT_ARMED role=%s tag=%s\n' "$role" "$tag"
ROOT
'@

$ServerScript = @'
set -euo pipefail
tag=$1 generation=$2
test "$(hostname -s)" = aegisroute-server
sudo -v
sudo bash -s -- "$tag" "$generation" <<'ROOT'
set -euo pipefail
tag=$1 generation=$2
[[ "$tag" =~ ^[0-9a-f]{12}$ && "$generation" =~ ^[123]$ ]]
run="/run/aegis-sftp-proof-$tag"
test ! -e "$run"

for unit in aegisroute-native-trust-publisher.service \
    aegisroute-native-live-policy.service aegisroute-native-live-controller.service \
    aegisroute-native-live-health-refresh.timer; do
    state=$(systemctl show "$unit" -p ActiveState --value)
    printf 'LIVE_DEPENDENCY unit=%s state=%s\n' "$unit" "$state"
done
for unit in aegisroute-native-live-policy.service aegisroute-native-live-controller.service \
    aegisroute-native-live-health-intake.service aegisroute-native-live-health-refresh.service \
    aegisroute-native-live-health-refresh.timer; do
    printf 'BOOT_DEPENDENCY unit=%s\n' "$unit"
    systemctl show "$unit" -p LoadState -p ActiveState -p UnitFileState -p FragmentPath \
        -p DropInPaths -p Transient -p RuntimeMaxUSec -p Triggers -p TriggeredBy \
        -p NextElapseUSecMonotonic
done
python3 - <<'PY'
import shlex
import subprocess
import time

name = 'org.freedesktop.systemd1'
for unit in ('aegisroute-native-trust-publisher.service',
             'aegisroute-native-live-policy.service',
             'aegisroute-native-live-controller.service',
             'aegisroute-native-live-health-refresh.timer'):
    subprocess.run(['systemctl', 'is-active', '--quiet', unit], check=True)
    if unit.endswith('.timer'):
        continue
    data = subprocess.check_output(['busctl', 'call', name, '/org/freedesktop/systemd1',
                                   name + '.Manager', 'GetUnit', 's', unit], text=True)
    path = shlex.split(data)[1]
    runtime = int(subprocess.check_output(['busctl', 'get-property', name, path,
                                          name + '.Service', 'RuntimeMaxUSec'], text=True).split()[1])
    if runtime == (1 << 64) - 1:
        print(f'PROOF_DEPENDENCY_LIFETIME unit={unit} remaining=infinity')
        continue
    active_since = int(subprocess.check_output(['busctl', 'get-property', name, path,
                                               name + '.Unit', 'ActiveEnterTimestampMonotonic'],
                                              text=True).split()[1])
    remaining = (active_since + runtime) / 1_000_000 - time.monotonic()
    print(f'PROOF_DEPENDENCY_LIFETIME unit={unit} remaining_seconds={int(remaining)}')
    if remaining < 145:
        raise SystemExit(f'Insufficient proof lifetime for {unit}')
PY
listeners=$(ss -Hln4t | awk '{print $4}')
last_port=17321
if [[ "$generation" = 2 ]]; then last_port=17323; fi
for edge in 10.51.0.1 10.52.0.1; do
    grep -Fxq "$edge:17203" <<<"$listeners"
    for ((port = 17310; port <= last_port; port++)); do grep -Fxq "$edge:$port" <<<"$listeners"; done
done
pid=$(systemctl show aegisroute-native-trust-publisher.service -p MainPID --value)
test "$pid" -gt 0
mapfile -d '' -t cmd <"/proc/$pid/cmdline"
[[ "${#cmd[@]}" = 5 && "${cmd[1]}" = watch && "${cmd[0]}" = /* ]]
test -x "${cmd[0]}"
test "$(grep '^generation=' "${cmd[2]}")" = "generation=$generation"
install -d -m 0755 "$run"
install -d -o troney -g "$(id -gn troney)" -m 0755 "$run/control"
install -m 0644 /dev/null "$run/run.log"
printf '%s\n' "${cmd[0]}" "${cmd[2]}" "${cmd[3]}" "${cmd[4]}" >"$run/publisher"
chmod 600 "$run/publisher"
printf '%s\n' "$generation" >"$run/generation"
if [[ "$generation" = 3 ]]; then chmod 0644 "$run/generation"; fi

cat >"$run/window.py" <<'PY'
import json
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

run, mode = Path(sys.argv[1]), sys.argv[2]
binary, policy, sequence, output = (run / 'publisher').read_text().splitlines()
db = 'file:/var/lib/aegis-control/native-trust-publication/authorization.db?mode=ro'
roles = ('client', 'edge', 'exit', 'http_return')
ledger = run / 'grants.json'
generation = int((run / 'generation').read_text())
expected_relays = {f'{domain}{index}{"-STAGED" if domain in "AB" else ""}'
                   for domain in 'ABCD' for index in (1, 2, 3)}
if generation == 2:
    expected_relays.update(('E1', 'F1'))

def read_state():
    with sqlite3.connect(db, uri=True, timeout=5) as con:
        rows = con.execute('SELECT role,version,allowed,expires_at FROM native_authorization').fetchall()
    if len(rows) != len(roles) or {r[0] for r in rows} != set(roles):
        raise RuntimeError('Unexpected authorization roles')
    if any(not isinstance(raw, bytes) or len(raw) != 8 for _, raw, _, _ in rows):
        raise RuntimeError('Invalid authorization version storage')
    return {role: (int.from_bytes(raw, 'big'), allowed, expiry)
            for role, raw, allowed, expiry in rows}

def authorize(role, version, allowed, expiry):
    subprocess.run([binary, 'authorize', policy, sequence, output, role,
                    str(version), str(allowed), str(expiry)], check=True, timeout=8)

if mode == 'close':
    errors = []
    try:
        if ledger.exists():
            receipt = json.loads(ledger.read_text())
            for role in roles:
                version, allowed, expiry = read_state()[role]
                if (version, allowed, expiry) == (receipt['versions'][role], 1, receipt['expiry']):
                    try:
                        authorize(role, version + 1, 0, 0)
                    except (OSError, subprocess.SubprocessError) as error:
                        errors.append(str(error))
        for record in run.glob('firewall-*'):
            zone, expression = record.read_text().splitlines()
            base = ['firewall-cmd', f'--zone={zone}']
            present = subprocess.run(base + [f'--query-rich-rule={expression}'],
                                     stdout=subprocess.DEVNULL, timeout=5)
            if present.returncode == 0:
                removal = subprocess.run(base + [f'--remove-rich-rule={expression}'],
                                         stdout=subprocess.DEVNULL, timeout=5)
                if removal.returncode != 0:
                    errors.append(f'RPC rule removal failed for {zone}')
            elif present.returncode != 1:
                errors.append(f'RPC rule query failed for {zone}')
        if errors or any(allowed or expiry for _, allowed, expiry in read_state().values()):
            print('LIVE_ALLOW_RESTORE_FAILED', flush=True)
            raise SystemExit(1)
        print('LIVE_ALLOW_RESTORED_DENY', flush=True)
    finally:
        (run / 'end').touch()
    raise SystemExit(0)

initial = read_state()
if any(allowed or expiry for _, allowed, expiry in initial.values()):
    raise SystemExit('LIVE_ALLOW_BLOCKED authorization baseline is not denied')
if mode == 'preflight':
    print('LIVE_ALLOW_BASELINE_DENIED', flush=True)
    raise SystemExit(0)

control = run / 'control'
for _ in range(1600):
    if (control / 'stop').exists():
        raise SystemExit(1)
    if (control / 'go').exists():
        break
    time.sleep(0.1)
else:
    raise SystemExit('Authorization window was never started')

for zone, iface, source, target in (
    ('aegis-client', 'eth1', '10.51.0.10', '10.51.0.1'),
    ('aegis-server', 'eth2', '10.52.0.10', '10.52.0.1'),
):
    actual = subprocess.check_output(['firewall-cmd', f'--get-zone-of-interface={iface}'], text=True).strip()
    if actual != zone:
        raise SystemExit(f'Unexpected firewall zone for {iface}: {actual}')
    rule = (f'rule priority="-22" family="ipv4" source address="{source}/32" '
            f'destination address="{target}/32" port port="17203" protocol="tcp" accept')
    base = ['firewall-cmd', f'--zone={zone}']
    query = subprocess.run(base + [f'--query-rich-rule={rule}'], stdout=subprocess.DEVNULL, timeout=5)
    if query.returncode == 1:
        subprocess.run(base + [f'--add-rich-rule={rule}', '--timeout=135'], check=True, timeout=5)
        (run / ('firewall-' + zone)).write_text(zone + '\n' + rule + '\n')
    elif query.returncode != 0:
        raise SystemExit(f'Firewall query failed on {iface}')

initial = read_state()
if any(allowed or expiry for _, allowed, expiry in initial.values()):
    raise SystemExit('Authorization baseline changed during preparation')
expiry = int(time.time()) + 105
versions = {role: initial[role][0] + 1 for role in roles}
ledger.write_text(json.dumps({'versions': versions, 'expiry': expiry}))
os.chmod(ledger, 0o600)
for role in roles:
    authorize(role, versions[role], 1, expiry)

deadline = time.monotonic() + 12
count = 0
while time.monotonic() < deadline:
    if (control / 'stop').exists():
        raise SystemExit(1)
    verified = subprocess.run([binary, 'verify', policy, sequence, output],
                              text=True, capture_output=True, timeout=5)
    lines = [line for line in verified.stdout.splitlines() if line.startswith('VERIFIED:')]
    count = len(lines)
    if verified.returncode == 0 and count == len(expected_relays) and \
            {line.split()[1] for line in lines} == expected_relays and all(
        all(name + '_allowed=1' in line for name in ('client', 'edge', 'exit')) for line in lines
    ):
        break
    time.sleep(0.8)
else:
    raise SystemExit(f'Fresh enabled signed publications could not be verified ({count}/{len(expected_relays)})')
print('LIVE_ALLOW_WINDOW_ACTIVE', flush=True)

while time.time() < expiry - 2 and not (control / 'stop').exists():
    time.sleep(0.2)
PY
chmod 600 "$run/window.py"
python3 "$run/window.py" "$run" preflight

systemd-run --quiet --unit="aegis-sftp-window-$tag" -p Type=exec \
    -p RuntimeMaxSec=295 -p TimeoutStopSec=35 \
    -p "StandardOutput=append:$run/run.log" -p StandardError=inherit \
    -p "ExecStopPost=/usr/bin/python3 $run/window.py $run close" \
    /usr/bin/flock -n /run/aegis-sftp-live-authorization.lock \
    /usr/bin/python3 "$run/window.py" "$run" open
printf 'SERVER_WINDOW_ARMED tag=%s\n' "$tag"
ROOT
'@

Write-Host "PROTECTED_SFTP_PROOF_TAG=$Tag"
if ($CandidateSha256) { Write-Host "PROTECTED_SFTP_PEER_CANDIDATE sha256=$PeerSelection map_generation=$InventoryGeneration" }
if ($RunnerAction -eq 'Stop') {
    if (Stop-LabProof @($Lab.Keys)) { exit 0 }
    exit 1
}

$TransferPass = $false
$CleanupPass = $false
$KeepArmed = $false
$TransferStarted = $false
try {
    if ($RunnerAction -eq 'Transfer') {
        # A second attempt for the same tag cannot create a second transfer.
        if ($InventoryGeneration -eq 3) { Confirm-ArmedGeneration }
        Wait-LabSelector 5
        Invoke-Lab $Server "systemctl is-active --quiet 'aegis-sftp-window-$Tag.service' && test ! -e '$Run/control/stop' && grep -Fxq LIVE_ALLOW_WINDOW_ACTIVE '$Run/run.log'"
        Invoke-Lab $Destination "systemctl is-active --quiet 'aegis-sftp-proof-$Tag.service' && test ! -e '$Run/control/stop' && grep -Fxq SFTP_DESTINATION_ARM_WAITING '$Run/run.log' && touch '$Run/control/go'"
        Wait-LabEvent $Destination 'BOUNDARY_LISTENER_READY' 8
        Invoke-Lab $Client "mkdir -m 0755 -- '$Run/control/test'"
        $TransferStarted = $true
    } else {
        foreach ($Role in $Lab.Keys) {
            $Login = $Lab[$Role]
            Invoke-Lab $Login "test ! -e '$Run' && test ! -L '$Run'"
        }
        $Mode = $RunnerAction.ToLowerInvariant()
        foreach ($Role in $Lab.Keys) {
            $Prepared.Add($Role)
            $Login = $Lab[$Role]
            if ($Role -eq 'server') {
                Send-LabScript $Login $ServerScript "'$Tag' '$InventoryGeneration'"
            } else {
                Send-LabScript $Login $EndpointScript "'$Role' '$Tag' '$CredentialTag' '$Mode' '$PeerSelection' '$InventoryGeneration' '$SourceCheck'"
            }
        }
        Invoke-Lab $Server "touch '$Run/control/go'"
        Wait-LabEvent $Server 'LIVE_ALLOW_WINDOW_ACTIVE' 25
        if ($RunnerAction -eq 'Run') {
            Invoke-Lab $Destination "touch '$Run/control/go'"
            Wait-LabEvent $Destination 'BOUNDARY_LISTENER_READY' 8
        } else {
            Wait-LabEvent $Destination 'SFTP_DESTINATION_ARM_WAITING' 8
        }
        Invoke-Lab $Client "touch '$Run/control/go'"
        if ($RunnerAction -eq 'Arm') {
            Wait-LabSelector 45
            $KeepArmed = $true
            Write-Host "PROTECTED_SFTP_ARMED tag=$Tag"
        }
    }
    if (!$KeepArmed) {
        Wait-LabEvent $Destination 'BOUNDARY_AUTHORIZATION_READY role=destination' 12
        Send-ReadySignal $Client 'outbound'
        Wait-LabEvent $Client 'BOUNDARY_AUTHORIZATION_READY role=client' 12
        Send-ReadySignal $Destination 'return'
        Wait-LabEvent $Client 'ENDPOINT_TRANSFER_PASS role=client' 40
        Wait-LabEvent $Destination 'ENDPOINT_TRANSFER_PASS role=destination' 10
        if ($ExpectedRoute -ne 'Any') {
            $ReturnReserves = if ($ExpectedRoute -eq 'ReturnReserve') { 1 } else { 0 }
            Confirm-ProofRoute client 3 0
            Confirm-ProofRoute destination 4 $ReturnReserves
        }
        $TransferPass = $true
    }
} catch {
    Write-Host "PROTECTED_SFTP_PROOF_FAILED $($_.Exception.Message)"
} finally {
    if (!$KeepArmed) {
        if ($TransferStarted) {
            $CleanupPass = Stop-LabProof @($Lab.Keys)
        } elseif ($Prepared.Count -gt 0) {
            $CleanupPass = Stop-LabProof ($Prepared.ToArray())
            $CleanupPass = $CleanupPass -and $Prepared.Count -eq $Lab.Count
        }
    }
}

if ($KeepArmed) { exit 0 }
Write-Host "PROTECTED_SFTP_TRANSFER_RESULT tag=$Tag both_endpoint_receipts=$TransferPass cleanup_verified=$CleanupPass"
if (-not ($TransferPass -and $CleanupPass)) { exit 1 }
if ($VerifyDestinationSource) {
    $Result = Confirm-DestinationSource
    if ($Result -ne 'verified') {
        Write-Host "PROTECTED_SFTP_DESTINATION_SOURCE_FAILED tag=$Tag result=$Result"
        exit 1
    }
    Write-Host "PROTECTED_SFTP_DESTINATION_SOURCE_PASS tag=$Tag family=ipv4 peer=10.52.0.10"
}
