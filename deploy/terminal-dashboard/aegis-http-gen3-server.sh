#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 || ! "${1:-}" =~ ^[a-f0-9]{12}$ ]]; then
    printf 'HTTP_SERVER_BLOCKED expected one 12-digit lowercase hexadecimal tag\n' >&2
    exit 2
fi
if [[ "$(hostname -s)" != aegisroute-server || "$(id -un)" != troney ]]; then
    printf 'HTTP_SERVER_BLOCKED unexpected host or operator account\n' >&2
    exit 2
fi
sudo -v
sudo -n -- /usr/bin/bash -s -- "$1" <<'ROOT'
set -euo pipefail
umask 077

tag=$1
run="/run/aegis-http-proof-$tag"
unit="aegis-http-window-$tag.service"
retained=/run/aegis-sftp-proof-9e21a4636fe2/window.py
helper_hash=91c4abf8fc3f12344f74854853193e52905998c58f2ba0f5c6f7a758bddeb2d9
publisher_unit=aegisroute-native-trust-publisher.service
publisher=/usr/local/libexec/aegisroute/aegis-native-trust-publish-reserve-v2
policy=/etc/aegisroute/native-trust/publication-http-v2.conf
sequence=/var/lib/aegis-control/native-trust-publication/sequences.db
snapshots=/var/lib/aegis-native-trust/snapshots
maintenance=/run/aegisroute-native-control-boot.lock
authorization=/run/aegis-sftp-live-authorization.lock

block() { printf 'HTTP_SERVER_BLOCKED %s\n' "$1" >&2; exit 1; }
[[ "$tag" =~ ^[a-f0-9]{12}$ && "$(hostname -s)" = aegisroute-server && "$(id -u)" = 0 ]] || block 'invalid root invocation'
[[ "$(getenforce)" = Enforcing ]] || block 'SELinux is not enforcing'
[[ ! -e "$run" && ! -L "$run" ]] || block 'proof directory already exists'

# Pin both existing coordination locks by inode before inspecting the live state.
for target in "$maintenance" "$authorization"; do
    if [[ -e "$target" || -L "$target" ]]; then
        [[ -f "$target" && ! -L "$target" ]] || block 'unsafe coordination lock'
    fi
done
exec {maintenance_fd}>>"$maintenance"
exec {authorization_fd}>>"$authorization"
check_lock() {
    local target=$1 fd=$2 entry
    entry="/proc/$$/fd/$fd"
    [[ -f "$target" && ! -L "$target" &&
       "$(stat -c '%d:%i' -- "$target")" = "$(stat -Lc '%d:%i' -- "$entry")" &&
       "$(stat -Lc '%u:%g:%h:%a' -- "$entry")" =~ ^0:0:1:(600|640|644)$ ]] || block 'unsafe coordination lock metadata'
}
check_lock "$maintenance" "$maintenance_fd"
check_lock "$authorization" "$authorization_fd"
/usr/bin/flock -n "$maintenance_fd" || block 'native maintenance lock is held'
/usr/bin/flock -n "$authorization_fd" || block 'native authorization lock is held'
running=$(systemctl list-units --type=service --state=active,activating,deactivating --no-legend --plain --no-pager \
    'aegis-http-window-*' 'aegis-sftp-window-*')
[[ -z "$running" ]] || block 'another HTTP or SFTP proof window is running'
[[ "$(systemctl show "$unit" -p LoadState --value)" = not-found ]] || block 'proof unit already exists'

for service in "$publisher_unit" aegisroute-native-live-policy.service \
    aegisroute-native-live-controller.service aegisroute-native-live-health-intake.service \
    aegisroute-native-live-health-refresh.timer; do
    systemctl is-active --quiet "$service" || block "inactive service $service"
done
[[ ! -e /etc/aegisroute/native-live-routes-v1/reserve-window.conf &&
   ! -L /etc/aegisroute/native-live-routes-v1/reserve-window.conf ]] || block 'a reserve approval window is present'

listeners=$(ss -Hln4t | awk '{print $4}')
for bank in 10.51.0.1 10.52.0.1; do
    grep -Fxq "$bank:17203" <<<"$listeners" || block "missing IPv4 Controller RPC at $bank"
    for (( port = 17310; port <= 17321; port++ )); do
        grep -Fxq "$bank:$port" <<<"$listeners" || block "missing primary entry listener $bank:$port"
    done
    for port in 17322 17323; do
        if grep -Fxq "$bank:$port" <<<"$listeners"; then block "reserve entry listener is active at $bank:$port"; fi
    done
done

pid=$(systemctl show "$publisher_unit" -p MainPID --value)
[[ "$pid" =~ ^[1-9][0-9]*$ ]] || block 'invalid live publisher PID'
mapfile -d '' -t args <"/proc/$pid/cmdline"
[[ "${#args[@]}" = 5 ]] || block 'unexpected live publisher argument count'
[[ "${args[0]}" = "$publisher" && "${args[1]}" = watch && "${args[2]}" = "$policy" &&
   "${args[3]}" = "$sequence" && "${args[4]}" = "$snapshots" &&
   "$(readlink -e -- "/proc/$pid/exe")" = "$publisher" && -x "$publisher" && ! -L "$publisher" &&
   "$(stat -c '%u:%g:%a:%h' -- "$publisher")" = 0:0:755:1 ]] || block 'live trust publisher differs from the verified installation'
[[ -f "$policy" && ! -L "$policy" && "$(grep '^generation=' "$policy")" = generation=3 ]] || block 'live publication generation is not 3'

[[ -d "${retained%/*}" && ! -L "${retained%/*}" &&
   "$(stat -c '%u:%g:%a' -- "${retained%/*}")" = 0:0:755 &&
   -f "$retained" && ! -L "$retained" && "$(stat -c '%u:%g:%a:%h' -- "$retained")" = 0:0:600:1 ]] || block 'retained authorization helper metadata differs'
printf '%s  %s\n' "$helper_hash" "$retained" | sha256sum --status --check - || block 'retained authorization helper digest differs'

mkdir -m 0755 -- "$run"
install -d -o troney -g "$(id -gn troney)" -m 0755 -- "$run/control"
install -m 0644 -- /dev/null "$run/run.log"
install -m 0600 -- "$retained" "$run/window.py"
printf '%s  %s\n' "$helper_hash" "$run/window.py" | sha256sum --status --check - || block 'staged authorization helper digest differs'
printf '%s\n' "$publisher" "$policy" "$sequence" "$snapshots" >"$run/publisher"
printf '3\n' >"$run/generation"
/usr/bin/python3 "$run/window.py" "$run" preflight

# The unit reacquires these same locks before it checks and opens authorization.
/usr/bin/flock -u "$authorization_fd"
/usr/bin/flock -u "$maintenance_fd"
systemd-run --quiet --unit="$unit" -p Type=exec -p UMask=0077 \
    -p RuntimeMaxSec=295 -p TimeoutStopSec=100 \
    -p "StandardOutput=append:$run/run.log" -p StandardError=inherit \
    -p "ExecStopPost=/usr/bin/flock -s -w 8 $maintenance /usr/bin/flock -w 8 $authorization /usr/bin/python3 $run/window.py $run close" \
    /usr/bin/flock -s -n "$maintenance" /usr/bin/flock -n "$authorization" \
    /usr/bin/python3 "$run/window.py" "$run" open
systemctl is-active --quiet "$unit" || block 'authorization window unit exited during setup'
printf 'HTTP_SERVER_WINDOW_ARMED tag=%s\n' "$tag"
ROOT
