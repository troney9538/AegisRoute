#!/usr/bin/env bash
set -euo pipefail
role=${1:?endpoint role required}
tag=${2:?proof tag required}
[[ $# = 2 && "$tag" =~ ^[0-9a-f]{12}$ ]]
[[ "$role" = client || "$role" = destination ]]
test "$(hostname -s)" = "aegisroute-$role"

sudo -v
sudo bash -s -- "$role" "$tag" <<'ROOT'
set -euo pipefail
role=$1
tag=$2
run="/run/aegis-http-proof-$tag"
account="aegis-$role"
unit="aegis-http-proof-$tag"
release=/usr/local/libexec/aegisroute/aegis-native-http-managed-peer-747a1dd585e5
map=/etc/aegisroute/native-entry-maps/generation-3.conf
pins=/etc/aegisroute/http-peer-v2
identity="/var/lib/$account/identity/identity.private"
boundary=aegis-native-boundary.service
if [[ "$role" = client ]]; then address=10.51.0.10; else address=10.52.0.10; fi

verify_file() {
    local file=$1 mode=$2 digest=$3
    [[ -f "$file" && ! -L "$file" && "$(stat -c '%u:%g:%a' "$file")" = "0:0:$mode" ]]
    printf '%s  %s\n' "$digest" "$file" | sha256sum -c -
}
verify_file "$release" 755 747a1dd585e51075f66e6147abc85ed7fdfa04fac23f7e2dea0d815fb2f87b32
verify_file "$map" 644 91aeb7240855e2ac33c9b8ad26fd22e794c6abe0af7a16aae19a1312d1a8191b
test -d "$pins"
runuser -u "$account" -- test -r "$identity"
systemctl is-active --quiet "$boundary"
ss -Hln4t 'sport = :17443' | awk -v address="$address:17443" '$4 == address {ready=1} END {exit !ready}'
if [[ "$role" = destination ]]; then
    app_unit=aegisroute-http-proof-app.service
    if ! systemctl is-active --quiet "$app_unit"; then
        if [[ "$(systemctl show "$app_unit" -p LoadState --value)" != loaded ]]; then
            printf 'HTTP_GEN3_APP_UNIT_MISSING unit=%s\n' "$app_unit" >&2
            exit 1
        fi
        systemctl start "$app_unit"
        printf 'HTTP_GEN3_APP_STARTED unit=%s\n' "$app_unit"
    fi
    for _ in {1..40}; do
        if ss -Hlnt4 'sport = :18080' | awk '$4 == "127.0.0.1:18080" {ready=1} END {exit !ready}'; then
            break
        fi
        sleep .1
    done
    if ! ss -Hlnt 'sport = :18080' | awk '$4 == "127.0.0.1:18080" {ready++; next} {other++} END {exit (ready != 1 || other != 0)}'; then
        printf 'HTTP_GEN3_APP_LISTENER_UNEXPECTED unit=%s\n' "$app_unit" >&2
        systemctl show "$app_unit" -p LoadState -p ActiveState -p SubState -p Result >&2
        exit 1
    fi
fi
[[ ! -e "$run" && ! -L "$run" ]]
install -d -m 0755 "$run"
install -d -o troney -g "$(id -gn troney)" -m 0755 "$run/control"
install -d -o "$account" -g "$(id -gn "$account")" -m 0755 "$run/data"
install -m 0644 /dev/null "$run/run.log"

cat >"$run/verify-http.py" <<'PY'
import hashlib
import re
import socket
import sys
from pathlib import Path

REQUEST = b"GET /proof HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n"
BODY_SHA256 = "296a6720e16944a4d412254481a938f743cb908b9ad0c59a255056c3ecb92c5a"
BODY_SIZE = 2240
MAX_RECORD = 4096


def verify_response(response):
    headers, separator, body = response.partition(b"\r\n\r\n")
    status = headers.split(b"\r\n", 1)[0]
    if len(response) > MAX_RECORD or not separator or not status.startswith(b"HTTP/1.0 200 "):
        raise RuntimeError("expected a complete HTTP/1.0 200 proof response")
    if len(body) != BODY_SIZE or hashlib.sha256(body).hexdigest() != BODY_SHA256:
        raise RuntimeError("HTTP proof body length or hash differs")
    print(f"bytes={len(body)} sha256={BODY_SHA256}")


if sys.argv[1] == "app":
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as channel:
        channel.settimeout(3)
        channel.connect(("127.0.0.1", 18080))
        channel.sendall(REQUEST)
        channel.shutdown(socket.SHUT_WR)
        with channel.makefile("rb") as body:
            verify_response(body.read(MAX_RECORD + 1))
elif sys.argv[1] == "record":
    with Path(sys.argv[2]).open("rb") as received:
        verify_response(received.read(MAX_RECORD + 1))
elif sys.argv[1] == "journal":
    access = re.compile(r'^(\S+) - - \[[^\r\n]+\] "GET /proof HTTP/1\.0" 200 (?:\d+|-)\s*$')
    observed = {match[1] for line in sys.stdin if (match := access.fullmatch(line))}
    print("loopback" if observed == {"127.0.0.1"} else "unexpected" if observed else "unavailable")
else:
    raise SystemExit("unknown HTTP verification mode")
PY
chmod 0644 "$run/verify-http.py"

if [[ "$role" = destination ]]; then
    app_result=$(/usr/bin/python3 -I "$run/verify-http.py" app)
    printf 'HTTP_GEN3_DESTINATION_APP_READY tag=%s %s\n' "$tag" "$app_result"
else
    request="$run/data/request"
    printf 'GET /proof HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n' >"$request"
    test "$(stat -c %s "$request")" = 59
    chown "$account:$(id -gn "$account")" "$request"
    chmod 0600 "$request"
fi

cat >"$run/endpoint.sh" <<'WORKER'
set -euo pipefail
role=$1
tag=$2
action=$3
run="/run/aegis-http-proof-$tag"
account="aegis-$role"
boundary=aegis-native-boundary.service
if [[ "$role" = client ]]; then address=10.51.0.10; else address=10.52.0.10; fi

if [[ "$action" = cleanup ]]; then
    result=1
    if systemctl start "$boundary" && systemctl is-active --quiet "$boundary"; then
        for _ in {1..30}; do
            if ss -Hln4t 'sport = :17443' |
               awk -v address="$address:17443" '$4 == address {ready=1} END {exit !ready}'; then
                result=0
                break
            fi
            sleep .1
        done
    fi
    printf 'HTTP_ENDPOINT_CLEANUP role=%s exit=%s\n' "$role" "$result"
    touch "$run/end"
    exit "$result"
fi

trap 'printf "HTTP_ENDPOINT_WORKER_EXIT role=%s exit=%s\n" "$role" "$?"' EXIT
for _ in {1..1500}; do
    [[ ! -e "$run/control/stop" ]] || exit 1
    [[ ! -f "$run/control/go" ]] || break
    sleep .1
done
test -f "$run/control/go"
systemctl stop "$boundary"

release=/usr/local/libexec/aegisroute/aegis-native-http-managed-peer-747a1dd585e5
map=/etc/aegisroute/native-entry-maps/generation-3.conf
pins=/etc/aegisroute/http-peer-v2
identity="/var/lib/$account/identity/identity.private"
record="$run/data/record"
peer() {
    runuser -u "$account" -- env \
        AEGIS_NATIVE_ENTRY_MAP="$map" \
        AEGIS_HTTP_BOUNDARY_READY_FILE="$run/control/peer-ready" \
        AEGIS_HTTP_PEER_RECEIVED_FILE="$run/control/peer-received" \
        "$release" "$1" "$role" "$tag" "$pins" "$identity" "$2"
}

wait_peer() {
    while kill -0 "$1" 2>/dev/null; do
        [[ ! -e "$run/control/stop" ]] || return 1
        sleep .1
    done
    wait "$1"
}

if [[ "$role" = destination ]]; then
    started=$(date -u '+%F %T.%6N UTC')
    peer boundary "$record" &
    wait_peer "$!"
    ended=$(date -u '+%F %T.%6N UTC')
    /usr/bin/python3 -I "$run/verify-http.py" record "$record.response" >/dev/null
    app_source=unavailable
    if observed=$(timeout 4s journalctl --no-pager --quiet --output=cat \
          --unit=aegisroute-http-proof-app.service --since="$started" --until="$ended" |
          /usr/bin/python3 -I "$run/verify-http.py" journal); then
        app_source=$observed
    fi
    case "$app_source" in
        loopback) printf 'HTTP_GEN3_APP_SOURCE_PASS tag=%s peer=127.0.0.1 evidence=journal\n' "$tag" ;;
        unexpected)
            printf 'HTTP_GEN3_APP_SOURCE_FAILED tag=%s reason=unexpected-peer\n' "$tag"
            exit 1
            ;;
        *) printf 'HTTP_GEN3_APP_SOURCE_UNAVAILABLE tag=%s\n' "$tag" ;;
    esac
    printf 'HTTP_GEN3_DESTINATION_PASS tag=%s\n' "$tag"
else
    peer boundary "$record" &
    receiver=$!
    for _ in {1..40}; do
        grep -Fxq 'BOUNDARY_LISTENER_READY role=client address=10.51.0.10:17443' "$run/run.log" && break
        kill -0 "$receiver"
        sleep .1
    done
    grep -Fxq 'BOUNDARY_LISTENER_READY role=client address=10.51.0.10:17443' "$run/run.log"
    peer send "$run/data/request" &
    wait_peer "$!"
    wait_peer "$receiver"
    result=$(/usr/bin/python3 -I "$run/verify-http.py" record "$record")
    printf 'HTTP_GEN3_CLIENT_PASS tag=%s %s\n' "$tag" "$result"
fi
WORKER
chmod 0644 "$run/endpoint.sh"
/usr/bin/bash -n "$run/endpoint.sh"
systemd-run --quiet --unit="$unit" \
    -p Type=exec -p RuntimeMaxSec=230 -p TimeoutStopSec=12 \
    -p "StandardOutput=append:$run/run.log" -p StandardError=inherit \
    -p "ExecStopPost=/usr/bin/bash $run/endpoint.sh $role $tag cleanup" \
    /usr/bin/bash "$run/endpoint.sh" "$role" "$tag" run
printf 'HTTP_ENDPOINT_ARMED role=%s tag=%s\n' "$role" "$tag"
ROOT
