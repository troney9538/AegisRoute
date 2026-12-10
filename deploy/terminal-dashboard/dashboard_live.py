"""Read the fixed lab status, shared SFTP proof, and role-local HTTP receipts."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
import json
import os
import re
import shlex
import socket
import subprocess

from dashboard_events import (
    Event,
    HTTP_PROOF_APP_SOURCE,
    HTTP_PROOF_CLIENT,
    HTTP_PROOF_DESTINATION,
    HTTP_PROOF_ENDPOINT_EXIT,
    parse_defense_receipt,
    parse_ordinary_receipt,
)


@dataclass(frozen=True)
class LiveRole:
    role: str
    reachable: bool
    services: dict[str, str]
    listeners: dict[str, bool]
    receipt: str = ""
    run_id: str = ""
    observed_at: str = ""
    activity: str = ""
    vpn_state: str = "unavailable"
    vpn_tag: str = ""
    proof_active: bool = False
    defense_events: tuple[Event, ...] = ()
    ordinary_events: tuple[Event, ...] = ()
    http_tag: str = ""
    http_receipt: str = ""
    client_action: str = ""


VM_CLIENT_ACTION_NAME = '.aegisroute-client-menu-action'
_TARGETS = {
    "client": "troney@192.168.1.187",
    "server": "troney@10.50.0.10",
    "destination": "troney@192.168.1.189",
}
_BOUNDARY = "aegis-native-boundary.service"
_SERVICES = {
    "client": (_BOUNDARY,),
    "server": (
        "aegisroute-native-trust-publisher.service",
        "aegisroute-native-live-controller.service",
        "aegisroute-native-live-policy.service",
        "aegisroute-native-live-health-intake.service",
        "aegisroute-native-live-health-refresh.timer",
    ),
    "destination": (_BOUNDARY, "aegisroute-http-proof-app.service"),
}
_LISTENERS = {
    "client": ("10.51.0.10:17443", "127.0.0.1:17222"),
    "server": ("10.51.0.1:17222", "10.52.0.1:17223") + tuple(
        f"{address}:{port}"
        for address in ("10.51.0.1", "10.52.0.1")
        for port in (17203, *range(17310, 17322))
    ),
    "destination": ("10.52.0.10:17443", "127.0.0.1:18080", "0.0.0.0:22"),
}
_SERVICE_STATES = (
    "active", "inactive", "activating", "deactivating", "failed",
    "reloading", "maintenance", "refreshing", "not-found",
)
_TAG = r"[0-9a-f]{12}"
_SSH_OPTIONS = (
    "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
    "-o", "UpdateHostKeys=no", "-o", "ConnectTimeout=3", "-o", "ConnectionAttempts=1",
    "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no", "-o", "ForwardX11=no",
    "-o", "PermitLocalCommand=no", "-o", "ControlMaster=no", "-o", "ControlPath=none",
    "-o", "ProxyCommand=none", "-o", "ProxyJump=none",
)
_MAX_RECEIPT_LINES = 96
_MAX_HTTP_RECEIPT_LINES = 24
_MAX_REPLY_BYTES = 32 * 1024
_ENDPOINT = r"(?P<endpoint>client|destination)"
_RELAY = r"[A-F][1-9][0-9]{0,2}(?:-STAGED)?"
_DIRECTION = r"(?:outbound|return)"
_HEALTH_TIME = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:Z|\+00:?00)"
_HEALTH_EVENT = rf"Policy applied signed health for {_RELAY} at sequence [1-9][0-9]{{0,19}}"
_MAX_HEALTH_LINES = 35
_BOUNDARY_PATTERNS = (
    rf"(?:BOUNDARY_AUTHORIZATION_READY|BOUNDARY_READINESS_RESTORED) role={_ENDPOINT}",
    rf"BOUNDARY_LISTENER_READY role={_ENDPOINT} address=10\.(?:51|52)\.0\.10:17443",
)
_AUTH_PATTERNS = (
    r"LIVE_ALLOW_(?:WINDOW_ACTIVE|RESTORED_DENY|BASELINE_DENIED)",
    r"NATIVE_AUTHORIZATION_COMMITTED role=(?:client|edge|exit|http_return) version=[0-9]{1,20} allowed=[01]",
)
_SIGNED_ROUTE_PATTERN = (
    rf"HTTP_SIGNED_ROUTE_SELECTED role={_ENDPOINT} entry_port=173[12][0-9] relays={_RELAY}(?:,{_RELAY}){{2,3}}"
)
_CIRCUIT_SENT_PATTERN = r"(?P<safe>CROSS_VM_CLIENT_SENT direction={direction} hops=[34])(?: session=rns-[0-9a-f]{{32}})?"
_RECEIPT_PATTERNS = (
    rf"ENDPOINT_TRANSFER_PASS role={_ENDPOINT} tag=(?P<tag>{_TAG})",
    rf"(?:ENDPOINT_CLEANUP|ENDPOINT_WORKER_EXIT) role={_ENDPOINT} exit=[0-9]{{1,3}}",
    *_BOUNDARY_PATTERNS,
    r"SFTP_DESTINATION_ARM_WAITING",
    rf"SFTP_NATIVE_STREAM_COMPLETE role={_ENDPOINT} sent=[0-9]{{1,20}}"
    r" received=[0-9]{1,20} authenticated_halves_closed=[012]",
    rf"SFTP_STREAM_RETIRE_SENT role={_ENDPOINT}",
    r"(?:CLIENT|DESTINATION)_SFTP_HASH_PASS bytes=[0-9]{1,12} sha256=[0-9a-f]{64}",
    r"DESTINATION_SSH_SOURCE=(?:[0-9]{1,3}(?:\.[0-9]{1,3}){3}|unavailable)",
    rf"DESTINATION_PROOF_CLEANUP_PASS tag=(?P<tag>{_TAG})",
    r"CLIENT_SELECTOR_REMOVED|DESTINATION_PROOF_KEY_REMOVED",
    *_AUTH_PATTERNS,
    rf"HOP {_DIRECTION} {_RELAY} [1-9][0-9]{{0,19}}",
    rf"{_RELAY}: hybrid circuit [1-9][0-9]{{0,19}} confirmed",
    r"Hybrid circuit [1-9][0-9]{0,19} confirmed",
    _SIGNED_ROUTE_PATTERN,
    _CIRCUIT_SENT_PATTERN.format(direction=_DIRECTION),
)
_HTTP_PEER_PATTERNS = (
    *_BOUNDARY_PATTERNS,
    _SIGNED_ROUTE_PATTERN,
    HTTP_PROOF_ENDPOINT_EXIT.pattern,
)
_HTTP_RECEIPT_PATTERNS = {
    "server": _AUTH_PATTERNS,
    "client": (
        *_HTTP_PEER_PATTERNS,
        _CIRCUIT_SENT_PATTERN.format(direction="outbound"),
        r"HTTP_BOUNDARY_RECORD_ACCEPTED role=client direction=return bytes=[0-9]{1,12}",
        HTTP_PROOF_CLIENT.pattern,
    ),
    "destination": (
        *_HTTP_PEER_PATTERNS,
        _CIRCUIT_SENT_PATTERN.format(direction="return"),
        r"HTTP_BOUNDARY_RECORD_ACCEPTED role=destination direction=outbound bytes=[0-9]{1,12}",
        HTTP_PROOF_DESTINATION.pattern,
        *(pattern.pattern for pattern, _ in HTTP_PROOF_APP_SOURCE),
        "HTTP_DESTINATION_RETURN_SENT",
    ),
}


def _safe_line(line: str, role: str, tag: str, patterns: tuple[str, ...] = _RECEIPT_PATTERNS) -> str:
    if len(line) > 512:
        return ""
    for pattern in patterns:
        match = re.fullmatch(pattern, line)
        if match:
            fields = match.groupdict()
            if fields.get("endpoint", role) == role and fields.get("tag", tag) == tag:
                return fields.get("safe", line)
    return ""


# Remote code runs in memory. Both sides check receipt lines against the same allowlist.
_REMOTE = (
    "RECEIPT_PATTERNS = " + repr(_RECEIPT_PATTERNS) + "\n"
    "HTTP_RECEIPT_PATTERNS = " + repr(_HTTP_RECEIPT_PATTERNS) + "\n"
    "SERVICE_STATES = " + repr(_SERVICE_STATES) + "\n"
    "TAG = " + repr(_TAG) + "\n"
    "MAX_RECEIPT_LINES = " + repr(_MAX_RECEIPT_LINES) + "\n"
    "MAX_HTTP_RECEIPT_LINES = " + repr(_MAX_HTTP_RECEIPT_LINES) + "\n"
    "VM_CLIENT_ACTION_NAME = " + repr(VM_CLIENT_ACTION_NAME) + "\n"
    "HEALTH_TIME = " + repr(_HEALTH_TIME) + "\n"
    "HEALTH_EVENT = " + repr(_HEALTH_EVENT) + "\n"
    "MAX_HEALTH_LINES = " + repr(_MAX_HEALTH_LINES) + "\n"
    + r"""
from datetime import datetime, timezone
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys

def probe_output(arguments, *, allow_partial=False):
    try:
        result = subprocess.run(
            arguments, text=True, encoding="utf-8", errors="replace",
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env={"PATH": "/usr/sbin:/usr/bin", "LC_ALL": "C"}, timeout=1.5,
        )
        return result.stdout if result.returncode == 0 or allow_partial else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def service_states(units):
    output = probe_output(["systemctl", "show", "--no-pager", "-p", "Id", "-p", "LoadState",
                           "-p", "ActiveState", *units], allow_partial=True)
    found = {}
    for paragraph in (output or "").strip().split("\n\n"):
        fields = dict(line.split("=", 1) for line in paragraph.splitlines() if "=" in line)
        name = fields.get("Id")
        state = "not-found" if fields.get("LoadState") == "not-found" else fields.get("ActiveState")
        if name in units and state in SERVICE_STATES:
            found[name] = state
    return found


def listener_states(endpoints):
    output = probe_output(["ss", "-Hln4t"])
    if output is None:
        return {}
    found = {parts[3] for line in output.splitlines() if len(parts := line.split()) >= 4}
    if "*:22" in found:
        found.add("0.0.0.0:22")
    return {endpoint: endpoint in found for endpoint in endpoints}


def health_activity():
    output = probe_output([
        "journalctl", "--unit=aegisroute-native-live-health-refresh.service",
        "--since", "2 minutes ago", "-n", str(MAX_HEALTH_LINES),
        "-o", "short-iso", "--utc", "--no-pager", "--quiet",
    ])
    activity = []
    pattern = rf"({HEALTH_TIME}) [^\r\n]{{1,250}}?: ({HEALTH_EVENT})"
    for line in (output or "").splitlines()[-MAX_HEALTH_LINES:]:
        if match := re.fullmatch(pattern, line):
            activity.append(" ".join(match.groups()))
    return activity


def trusted_file(info, kind):
    return info.st_uid == 0 and not info.st_mode & 0o022 and kind(info.st_mode)


def proof_log(tag, kind="sftp"):
    if not re.fullmatch(TAG, tag):
        return None
    directory = Path("/run") / (f"aegis-{kind}-proof-" + tag)
    log = directory / "run.log"
    try:
        if trusted_file(directory.lstat(), stat.S_ISDIR) and trusted_file(log.lstat(), stat.S_ISREG):
            return log
    except OSError:
        pass
    return None


def newest_proof(kind="sftp"):
    latest = (0, "")
    prefix = f"aegis-{kind}-proof-"
    for directory in Path("/run").glob(prefix + "*"):
        tag = directory.name.removeprefix(prefix)
        if log := proof_log(tag, kind):
            try:
                latest = max(latest, (log.lstat().st_mtime_ns, tag))
            except OSError:
                continue
    return latest


def selector_status(listeners, services):
    active = probe_output([
        "systemctl", "list-units", "--type=service",
        "--state=active,activating,deactivating", "--full", "--plain",
        "--no-legend", "--no-pager", "aegis-sftp-proof-*.service",
    ])
    if active is None or "127.0.0.1:17222" not in listeners:
        return "unavailable", ""
    tags = {}
    for row in active.splitlines():
        columns = row.split()
        if len(columns) >= 3 and (match := re.fullmatch(rf"aegis-sftp-proof-({TAG})\.service", columns[0])):
            tags[match[1]] = columns[2]
    if not tags:
        off = (not listeners["127.0.0.1:17222"] and
               services.get("aegis-native-boundary.service") == "active")
        if off:
            for directory in Path("/run").glob("aegis-sftp-proof-*"):
                tag = directory.name.removeprefix("aegis-sftp-proof-")
                log = proof_log(tag)
                if log is not None and log.with_name("selector-installed").exists():
                    if "CLIENT_SELECTOR_REMOVED" not in proof_receipt("client", tag):
                        return "pending", tag
        return ("off" if off else "unavailable"), ""
    if len(tags) != 1:
        return "unavailable", ""
    tag, service_state = next(iter(tags.items()))
    log = proof_log(tag)
    if (log is None or service_state != "active" or not listeners["127.0.0.1:17222"] or
        (log.parent / "control/test").exists() or (log.parent / "control/stop").exists() or
        log.with_name("end").exists()):
        return "pending", tag

    try:
        fd = os.open(log.with_name("vpn-state"), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as receipt:
            info = os.fstat(receipt.fileno())
            if not trusted_file(info, stat.S_ISREG) or info.st_mode & 0o7777 != 0o644:
                return "pending", tag
            source = receipt.read(129)
        match = re.fullmatch(rb"VPN_SELECTOR_VERIFIED " + tag.encode() + rb" ([0-9]{1,12})\n", source)
        if match and 0 <= int(datetime.now(timezone.utc).timestamp()) - int(match[1]) <= 3:
            return "on", tag
    except OSError:
        pass
    return "pending", tag


def check_http_endpoint():
    endpoint = http.client.HTTPConnection("127.0.0.1", 18080, timeout=2)
    try:
        endpoint.request("GET", "/proof", headers={"Host": "localhost", "Connection": "close"})
        response = endpoint.getresponse()
        body = response.read(65537)
        if not body or len(body) > 65536:
            return {"status": response.status, "error": "unexpected body size"}
        return {"status": response.status, "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}
    except (OSError, http.client.HTTPException):
        return {"error": "loopback HTTP endpoint unavailable"}
    finally:
        endpoint.close()


def proof_is_active(role, tag):
    log = proof_log(tag)
    if log is None or log.with_name("end").exists() or (log.parent / "control/stop").exists():
        return False
    prefix = "aegis-sftp-window-" if role == "server" else "aegis-sftp-proof-"
    return probe_output(["systemctl", "is-active", "--quiet", prefix + tag + ".service"]) is not None


def read_proof_receipt(log, role, tag, patterns, max_lines):
    if log is None:
        return []
    limit = 128 * 1024
    try:
        fd = os.open(log, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as receipt:
            info = os.fstat(receipt.fileno())
            if not trusted_file(info, stat.S_ISREG):
                return []
            offset = max(0, info.st_size - limit)
            receipt.seek(offset)
            data = receipt.read(limit)
    except OSError:
        return []
    if offset:
        data = data.partition(b"\n")[2]
    lines = data.rpartition(b"\n")[0].decode("utf-8", errors="replace").split("\n")
    filtered = []
    for line in lines:
        if len(line) > 512:
            continue
        for pattern in patterns:
            match = re.fullmatch(pattern, line)
            if match:
                fields = match.groupdict()
                if fields.get("endpoint", role) == role and fields.get("tag", tag) == tag:
                    filtered.append(fields.get("safe", line))
                break
    return filtered[-max_lines:]


def proof_receipt(role, tag):
    return read_proof_receipt(proof_log(tag), role, tag, RECEIPT_PATTERNS, MAX_RECEIPT_LINES)


def dashboard_receipt(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as receipt:
            info = os.fstat(receipt.fileno())
            if not trusted_file(info, stat.S_ISREG) or info.st_nlink != 1 or info.st_size > 4096:
                return {}
            data = receipt.read(4097)
        if len(data) > 4096 or not data.endswith(b"\n"):
            return {}
        observed = datetime.fromtimestamp(info.st_mtime, timezone.utc).isoformat(timespec="seconds")
        return {"lines": data.decode("ascii").splitlines(), "observed_at": observed}
    except (OSError, UnicodeError):
        return {}


def client_menu_action():
    try:
        fd = os.open(Path.home() / VM_CLIENT_ACTION_NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as action:
            info = os.fstat(action.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or info.st_nlink != 1 or info.st_mode & 0o077 or info.st_size > 31):
                return ""
            return action.read(32).decode("ascii")
    except (OSError, UnicodeError):
        return ""


phase, role, *args = sys.argv[1:]
if socket.gethostname().split(".", 1)[0] != "aegisroute-" + role:
    raise SystemExit(1)
if phase == "status":
    units, endpoints = map(json.loads, args)
    candidate_time, candidate_tag = newest_proof() if role in {"server", "client"} else (0, "")
    services = service_states(units)
    listeners = listener_states(endpoints)
    vpn_state, vpn_tag = selector_status(listeners, services) if role == "client" else ("unavailable", "")
    _, http_tag = newest_proof("http")
    http_receipt = read_proof_receipt(
        proof_log(http_tag, "http"), role, http_tag, HTTP_RECEIPT_PATTERNS[role], MAX_HTTP_RECEIPT_LINES,
    )
    payload = {
        "services": services, "listeners": listeners, "candidate_tag": candidate_tag,
        "candidate_time": candidate_time, "observed_at": datetime.now(timezone.utc).isoformat(),
        "activity": health_activity() if role == "server" else [],
        "vpn_state": vpn_state, "vpn_tag": vpn_tag,
        "client_action": client_menu_action() if role == "client" else "",
        "paper_defense": dashboard_receipt("/run/aegisroute-paper-defense.log") if role in {"server", "destination"} else {},
        "ordinary_sftp": dashboard_receipt("/run/aegisroute-ordinary-sftp.log") if role == "client" else {},
        "http_tag": http_tag, "http_receipt": http_receipt,
    }
elif phase == "receipt":
    (tag,) = args
    payload = {"receipt": proof_receipt(role, tag), "proof_active": proof_is_active(role, tag)}
elif phase == "http" and role == "destination":
    payload = check_http_endpoint()
else:
    raise SystemExit(1)
print(json.dumps(payload, separators=(",", ":")))
"""
)


def _query(role: str, phase: str, *arguments: str) -> dict:
    script = ("/usr/bin/python3", "-I", "-c", _REMOTE, phase, role, *arguments)
    local_role = os.name != "nt" and socket.gethostname().split(".", 1)[0] == f"aegisroute-{role}"
    command = script if local_role else ("ssh", *_SSH_OPTIONS, _TARGETS[role], shlex.join(script))
    try:
        result = subprocess.run(
            command,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=6,
        )
        if result.returncode == 0 and len(result.stdout) <= _MAX_REPLY_BYTES:
            payload = json.loads(result.stdout)
            if isinstance(payload, dict):
                return payload
    except (OSError, subprocess.TimeoutExpired, ValueError):
        pass
    return {}


def _utc_timestamp(value: object) -> str:
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value)
            if parsed.utcoffset() == timedelta(0):
                return parsed.isoformat(timespec="seconds")
        except ValueError:
            pass
    return ""


def _status(role: str) -> tuple[LiveRole, tuple[int, str]]:
    payload = _query(role, "status", json.dumps(_SERVICES[role]), json.dumps(_LISTENERS[role]))
    if not (observed_at := _utc_timestamp(payload.get("observed_at"))):
        return LiveRole(role, False, {}, {}), (0, "")
    services = payload.get("services")
    service_states = {
        name: services[name] for name in _SERVICES[role]
        if isinstance(services, dict) and services.get(name) in _SERVICE_STATES
    }
    listeners = payload.get("listeners")
    listener_states = {
        name: listeners[name] for name in _LISTENERS[role]
        if isinstance(listeners, dict) and type(listeners.get(name)) is bool
    }
    tag, modified = payload.get("candidate_tag"), payload.get("candidate_time")
    candidate = (0, "")
    if (role in {"server", "client"} and isinstance(tag, str) and re.fullmatch(_TAG, tag)
            and type(modified) is int and modified > 0):
        candidate = (modified, tag)
    events = payload.get("activity")
    activity = []
    if role == "server" and isinstance(events, list):
        for line in events[-_MAX_HEALTH_LINES:]:
            if isinstance(line, str) and (match := re.fullmatch(rf"({_HEALTH_TIME}) ({_HEALTH_EVENT})", line)):
                stamp = _utc_timestamp(match[1])
                if stamp:
                    activity.append(f"{stamp} {match[2]}")
    vpn_state, vpn_tag = "unavailable", ""
    if role == "client":
        state, run = payload.get("vpn_state"), payload.get("vpn_tag")
        if state == "off":
            vpn_state = state
        elif state in ("on", "pending") and isinstance(run, str) and re.fullmatch(_TAG, run):
            vpn_state, vpn_tag = state, run
    defense_events = ()
    defense = payload.get("paper_defense")
    if isinstance(defense, dict) and (stamp := _utc_timestamp(defense.get("observed_at"))):
        defense_events = parse_defense_receipt(defense.get("lines"), role, stamp)
    ordinary_events = ()
    ordinary = payload.get("ordinary_sftp")
    if isinstance(ordinary, dict) and (stamp := _utc_timestamp(ordinary.get("observed_at"))):
        ordinary_events = parse_ordinary_receipt(ordinary.get("lines"), role, stamp)
    http_tag, http_receipt = _http_activity(payload, role)
    action = payload.get("client_action")
    client_action = action if role == "client" and isinstance(action, str) and len(action) < 32 else ""
    return LiveRole(role, True, service_states, listener_states, observed_at=observed_at,
                    activity="\n".join(activity), vpn_state=vpn_state, vpn_tag=vpn_tag,
                    defense_events=defense_events, ordinary_events=ordinary_events,
                    http_tag=http_tag, http_receipt=http_receipt, client_action=client_action), candidate


def _http_activity(payload: dict, role: str) -> tuple[str, str]:
    tag, lines = payload.get("http_tag"), payload.get("http_receipt")
    if not isinstance(tag, str) or not re.fullmatch(_TAG, tag) or not isinstance(lines, list):
        return "", ""
    receipt = "\n".join(
        safe for line in lines[-_MAX_HTTP_RECEIPT_LINES:]
        if isinstance(line, str) and (safe := _safe_line(line, role, tag, _HTTP_RECEIPT_PATTERNS[role]))
    )
    return tag, receipt


def _receipt(status: LiveRole, tag: str) -> LiveRole:
    payload = _query(status.role, "receipt", tag) if status.reachable else {}
    lines = payload.get("receipt")
    receipt = ""
    if isinstance(lines, list):
        receipt = "\n".join(
            safe for line in lines[-_MAX_RECEIPT_LINES:]
            if isinstance(line, str) and (safe := _safe_line(line, status.role, tag))
        )
    return replace(status, run_id=tag, receipt=receipt, proof_active=payload.get("proof_active") is True)


def collect_live() -> list[LiveRole]:
    """Collect current status, the shared SFTP proof, and each role's latest HTTP receipt."""
    with ThreadPoolExecutor(max_workers=len(_TARGETS)) as executor:
        statuses, candidates = zip(*executor.map(_status, _TARGETS))
        client_tag = next((status.vpn_tag for status in statuses if status.role == "client"), "")
        _, newest_tag = max(candidates)
        tag = client_tag or newest_tag
        if tag:
            return list(executor.map(lambda status: _receipt(status, tag), statuses))
    return list(statuses)


def destination_http_check() -> str:
    payload = _query("destination", "http")
    status, length, digest = (payload.get(key) for key in ("status", "bytes", "sha256"))
    if status == 200 and type(length) is int and 0 < length <= 65536 and isinstance(digest, str):
        if re.fullmatch(r"[0-9a-f]{64}", digest):
            return f"Destination HTTP app PASS | VM loopback /proof | HTTP 200 | {length:,} bytes | SHA-256 {digest}"
    if type(status) is int and 100 <= status <= 599:
        return f"Destination HTTP app check failed | VM loopback /proof | HTTP {status}"
    return "Destination HTTP app unavailable | VM loopback /proof"
