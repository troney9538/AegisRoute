#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 ]]; then
    printf 'Usage: bash -s -- client|server|destination\n' >&2
    exit 2
fi
role=$1
case "$role" in
    client|server|destination) ;;
    *) printf 'Usage: bash -s -- client|server|destination\n' >&2; exit 2 ;;
esac

fail() {
    printf 'AEGIS_PRIMARY_RUNTIME_BLOCKED role=%s reason=%s\n' "$role" "$1" >&2
    exit 1
}

require_active() {
    systemctl is-active --quiet "$1" || fail "inactive unit $1"
}

require_listener() {
    grep -Fxq -- "$1" <<<"$listeners" || fail "missing IPv4 listener $1"
}

require_digest() {
    printf '%s  %s\n' "$2" "$1" | sha256sum --status --check - || fail "SHA-256 mismatch or unreadable file $1"
}

require_pinned_file() {
    local file=$1 mode=$2 digest=$3
    [[ -f "$file" && ! -L "$file" && "$(stat -c '%u:%g:%a' -- "$file")" == "0:0:$mode" ]] ||
        fail "missing or unexpected metadata for $file"
    require_digest "$file" "$digest"
}

[[ "$(hostname -s)" == "aegisroute-$role" ]] || fail "expected hostname aegisroute-$role"
listeners=$(ss -Hln4t | awk '{print $4}') || fail 'unable to read IPv4 TCP listeners'

if [[ "$role" == server ]]; then
    for unit in aegisroute-native-trust-publisher.service \
        aegisroute-native-live-policy.service aegisroute-native-live-controller.service \
        aegisroute-native-live-health-intake.service aegisroute-native-live-health-refresh.timer; do
        require_active "$unit"
    done
    for edge in 10.51.0.1 10.52.0.1; do
        require_listener "$edge:17203"
        for port in {17310..17321}; do
            require_listener "$edge:$port"
        done
    done
    require_listener 10.51.0.1:17222
    require_listener 10.52.0.1:17223

    # The HTTP runner verifies this retained helper's digest after elevation.
    helper=/run/aegis-sftp-proof-9e21a4636fe2/window.py
    [[ -f "$helper" && ! -L "$helper" && "$(stat -c '%u:%g:%a:%h' -- "$helper")" == '0:0:600:1' ]] ||
        fail 'historical Gen3 HTTP authorization helper is absent or has unexpected metadata'
else
    if [[ "$role" == client ]]; then
        endpoint=10.51.0.10
    else
        endpoint=10.52.0.10
    fi
    require_active aegis-native-boundary.service
    require_listener "$endpoint:17443"
    require_pinned_file /etc/aegisroute/native-entry-maps/generation-3.conf 644 \
        91aeb7240855e2ac33c9b8ad26fd22e794c6abe0af7a16aae19a1312d1a8191b
    require_pinned_file /usr/local/libexec/aegisroute/aegis-native-http-managed-peer-747a1dd585e5 755 \
        747a1dd585e51075f66e6147abc85ed7fdfa04fac23f7e2dea0d815fb2f87b32
    require_pinned_file /usr/local/libexec/aegisroute/aegis-native-sftp-stream-peer-e1babc0e13a2 755 \
        e1babc0e13a27623547433451e36ae6e4a07f666970df17ed97f884e847191d9

    if [[ "$role" == client ]]; then
        command -v pwsh >/dev/null || fail 'pwsh is required by the proof runners'
        fixture=/home/troney/aegis-sftp-acceptance.e9kQ4C/payload.bin
        [[ -f "$fixture" && -r "$fixture" && "$(stat -c '%s' -- "$fixture")" == 4194304 ]] ||
            fail 'the 4 MiB SFTP fixture is missing or unreadable'
        require_digest "$fixture" dbcdddaef42df16c7f85c0261890645f2a19946259e2a2dececcf9dcf9494307
        known_hosts=/home/troney/.ssh/aegis-sftp-off-known_hosts
        [[ -f "$known_hosts" && ! -L "$known_hosts" ]] && \
            ssh-keygen -F '[10.51.0.1]:17222' -f "$known_hosts" >/dev/null 2>&1 ||
            fail 'the ordinary SFTP entry host key is unavailable'
        [[ -r /home/troney/aegis-sftp-live-288e06e06475/proof_ed25519 ]] ||
            fail 'the protected SFTP proof identity is unavailable'
    else
        require_active aegisroute-http-proof-app.service
        loopback=$(ss -Hlnt 'sport = :18080' | awk '{print $4}') || fail 'unable to read proof HTTP listeners'
        [[ "$loopback" == '127.0.0.1:18080' ]] || fail 'the proof HTTP application is not listening only on loopback'
        body_hash=$(curl --noproxy '*' --fail --silent --show-error --max-time 4 --max-filesize 2240 \
            http://127.0.0.1:18080/proof | sha256sum) || fail 'unable to read the destination HTTP proof body'
        [[ "${body_hash%% *}" == 296a6720e16944a4d412254481a938f743cb908b9ad0c59a255056c3ecb92c5a ]] ||
            fail 'the destination HTTP proof body failed its SHA-256 check'
    fi
fi

printf 'AEGIS_PRIMARY_RUNTIME_READY role=%s\n' "$role"
