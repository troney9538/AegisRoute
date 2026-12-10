"""Parse the metadata events used by the AegisRoute terminal dashboard."""

from dataclasses import dataclass, replace
from ipaddress import ip_address
import json
import re


@dataclass(frozen=True)
class Event:
    kind: str
    message: str
    role: str = ""
    direction: str = ""
    relays: tuple[str, ...] = ()
    observed_at: str = ""
    run_id: str = ""


_ROLES = frozenset({"client", "server", "destination", "evaluation"})
_ENDPOINT = r"(client|destination)"
_RELAY = r"[A-F][1-9][0-9]{0,2}(?:-STAGED)?"
_NUMBER = r"[0-9]{1,20}"
_HASH = r"[0-9a-f]{64}"
_TAG = r"[0-9a-f]{12}"
_ADDRESS = r"[0-9A-Fa-f:.]{2,45}"
_ISO_PREFIX = re.compile(
    r"^([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})) "
    r"(?:(?:aegisroute-(?:server|client|destination|evaluation) )?"
    r"(?:aegis[a-z0-9-]{0,75}|podman)\[[0-9]{1,10}\]: )?"
)

_ROUTE = re.compile(
    rf"HTTP_SIGNED_ROUTE_SELECTED role={_ENDPOINT} entry_port=([0-9]{{1,5}})"
    rf" relays=({_RELAY}(?:,{_RELAY}){{2,3}})"
)
_HYBRID = re.compile(rf"({_RELAY}): hybrid circuit ({_NUMBER}) confirmed")
_CIRCUIT = re.compile(rf"Hybrid circuit ({_NUMBER}) confirmed")
_HOP = re.compile(rf"HOP (outbound|return) ({_RELAY}) ({_NUMBER})")
_SFTP_HASH = re.compile(
    rf"(CLIENT|DESTINATION)_SFTP_HASH_PASS bytes=({_NUMBER}) sha256=({_HASH})"
)
_SFTP_BASELINE = re.compile(rf"SFTP_BASELINE_HASH_PASS bytes=({_NUMBER}) sha256=({_HASH})")
_SFTP_OFF = re.compile(
    rf"SFTP_OFF_(CLIENT|DESTINATION)_PASS tag=({_TAG}) bytes=({_NUMBER})(?: sha256=({_HASH}))?"
)
_STREAM = re.compile(
    rf"SFTP_NATIVE_STREAM_COMPLETE role={_ENDPOINT} sent=({_NUMBER}) received=({_NUMBER})"
    r" authenticated_halves_closed=([012])"
)
_STREAM_RETIRE = re.compile(rf"SFTP_STREAM_RETIRE_SENT role={_ENDPOINT}")
_ENDPOINT_TRANSFER = re.compile(rf"ENDPOINT_TRANSFER_PASS role={_ENDPOINT} tag=({_TAG})")
_ENDPOINT_EXIT = re.compile(
    rf"ENDPOINT_(CLEANUP|WORKER_EXIT) role={_ENDPOINT} exit=([0-9]{{1,3}})"
)
_SFTP_RESULT = re.compile(
    rf"PROTECTED_SFTP_TRANSFER_RESULT tag=({_TAG}) both_endpoint_receipts=(True|False)"
    r" cleanup_verified=(True|False)"
)
_HTTP = re.compile(
    rf"HTTP_LIVE_RETURN_PASS status=(200) bytes=({_NUMBER}) body_sha256=({_HASH})"
)
_HTTP_DESTINATION = re.compile(
    rf"DESTINATION_RESPONSE_READY http=(200) bytes=({_NUMBER}) sha256=({_HASH})"
)
HTTP_PROOF_CLIENT = re.compile(
    rf"HTTP_GEN3_CLIENT_PASS tag=(?P<tag>{_TAG}) bytes=(?P<size>[1-9][0-9]{{0,4}}) sha256=(?P<digest>{_HASH})"
)
HTTP_PROOF_DESTINATION = re.compile(rf"HTTP_GEN3_DESTINATION_PASS tag=(?P<tag>{_TAG})")
HTTP_PROOF_APP_SOURCE = (
    (re.compile(rf"HTTP_GEN3_APP_SOURCE_PASS tag=(?P<tag>{_TAG}) peer=127\.0\.0\.1 evidence=journal"),
     "HTTP app peer verified from its journal | 127.0.0.1"),
    (re.compile(rf"HTTP_GEN3_APP_SOURCE_FAILED tag=(?P<tag>{_TAG}) reason=unexpected-peer"),
     "Unexpected HTTP app peer | review"),
    (re.compile(rf"HTTP_GEN3_APP_SOURCE_UNAVAILABLE tag=(?P<tag>{_TAG})"),
     "HTTP app peer evidence unavailable"),
)
HTTP_PROOF_ENDPOINT_EXIT = re.compile(
    r"HTTP_ENDPOINT_(?P<phase>CLEANUP|WORKER_EXIT) role=(?P<endpoint>client|destination) exit=(?P<status>[0-9]{1,3})"
)
_HTTP_RECORD = re.compile(
    rf"HTTP_BOUNDARY_RECORD_ACCEPTED role={_ENDPOINT} direction=(outbound|return)"
    rf" bytes=({_NUMBER})"
)
_CIRCUIT_SENT = re.compile(
    r"CROSS_VM_CLIENT_SENT direction=(outbound|return) hops=([34])"
    r"(?: session=rns-[0-9a-f]{32})?"
)
_BOUNDARY_READY = re.compile(rf"BOUNDARY_AUTHORIZATION_READY role={_ENDPOINT}")
_BOUNDARY_RESTORED = re.compile(rf"BOUNDARY_READINESS_RESTORED role={_ENDPOINT}")
_BOUNDARY_LISTEN = re.compile(
    rf"BOUNDARY_LISTENER_READY role={_ENDPOINT} address=(10\.(?:51|52)\.0\.10):17443"
)
_BOUNDARY_CONNECT = re.compile(
    rf"AEGIS_EVENT=NATIVE_BOUNDARY_CONNECT CIRCUIT_ID=({_NUMBER})"
    r" RESULT=(SUCCESS|FAILED|MISSING_CREDENTIALS)"
)
_HEALTH = re.compile(rf"Policy applied signed health for ({_RELAY}) at sequence ({_NUMBER})")
_STATUS = re.compile(
    rf"(?:(?:CONTROLLER_ROUTE_STATUS|LIVE_ROUTES_RECOVERED|CONTROLLER_INVENTORY) )?"
    rf"code=([0-9]{{1,3}}) generation=({_NUMBER}) health=([0-9]{{1,2}})"
    rf" eligible3=([01]) eligible4=([01]) credentials_issued=({_NUMBER})"
)
_TERMINAL = re.compile(
    rf"AEGIS_EVENT=NATIVE_TERMINAL_SEND CIRCUIT_ID=({_NUMBER})"
    rf"(?: BYTES=({_NUMBER}) RESULT=SUCCESS| RESULT=FAILED)"
)
_RETIREMENT = re.compile(
    rf"AEGIS_EVENT=NATIVE_RECURSIVE_RETIREMENT CIRCUIT_ID=({_NUMBER}) RELAY_ID=({_RELAY})"
    r" TERMINAL=([01]) LOCAL_STATE=RETIRED ALLOCATION_RETIRED=([01])"
    r" RESULT=(SUCCESS|PARTIAL_FAILURE)"
)
_FORWARD_DENIED = re.compile(
    rf"AEGIS_EVENT=NATIVE_FORWARDING CIRCUIT_ID=({_NUMBER})"
    r" RESULT=(INVALID_INITIATOR|NO_AUTHORIZED_TARGET)"
)
_SSH_SOURCE = re.compile(rf"DESTINATION_SSH_SOURCE=({_ADDRESS}|unavailable)")
_CLEANUP = re.compile(rf"DESTINATION_PROOF_CLEANUP_PASS tag=({_TAG})")
_AUTH_COMMIT = re.compile(
    rf"NATIVE_AUTHORIZATION_COMMITTED role=(client|edge|exit|http_return)"
    rf" version=({_NUMBER}) allowed=([01])"
)
_BOOT = re.compile(r"CONTROL_BOOT_CUTOVER_PASS policies_and_state_reused=1 units=([0-9]{1,2})")
_FIXTURE_TEST = re.compile(
    r"REPO_FIXTURE_PASS (aegis-(?:adaptive-route-allocator|native-controller-allocation|"
    r"native-controller-positive|route-policy-socket-integration)-test)"
)
_FIXTURE_RUN = re.compile(
    r"RESERVE_REPO_REGRESSION_PASS scope=committed_code_fixture commit=([0-9a-f]{7,40})"
)
_EXACT = {
    "SFTP_DESTINATION_ARM_WAITING": Event("boundary", "Destination is ready to start the SFTP proof", "destination"),
    "LIVE_ALLOW_RESTORED_DENY": Event("auth", "Proof authorization restored to DENY", "server"),
    "LIVE_ALLOW_BASELINE_DENIED": Event("auth", "Proof began with authorization at DENY", "server"),
    "LIVE_ALLOW_WINDOW_ACTIVE": Event("auth", "Scoped proof authorization window opened", "server"),
    "CONTROL_BOOT_DENY_CONFIRMED": Event("auth", "Control-plane DENY baseline confirmed", "server"),
    "DENY_BASELINE_CONFIRMED": Event("auth", "DENY baseline confirmed", "server"),
    "CLIENT_SELECTOR_REMOVED": Event("recovery", "Client proof selector removed", "client"),
    "DESTINATION_PROOF_KEY_REMOVED": Event(
        "recovery", "Destination proof credential removed", "destination"
    ),
    "CONTROL_BOOT_ROLLBACK_COMPLETE current_databases_reused=1": Event(
        "recovery", "Control-plane rollback completed with current databases", "server"
    ),
    "DESTINATION_RETURN_PROCESS_PASS": Event(
        "http", "Destination return process completed", "destination", "return"
    ),
    "HTTP_DESTINATION_RETURN_SENT": Event(
        "http", "Destination sent an independent return", "destination", "return"
    ),
}


def parse_defense_receipt(lines: object, role: str, observed_at: str) -> tuple[Event, ...]:
    """Interpret the bounded, role-local route and exposure results."""
    if (role not in ("server", "destination") or not isinstance(lines, list)
            or not 1 <= len(lines) <= 8 or any(not isinstance(line, str) or len(line) > 256 for line in lines)):
        return ()
    audit = re.fullmatch(rf"PAPER_DEFENSE_AUDIT tag=({_TAG})", lines[0])
    outcome = re.fullmatch(r"PAPER_DEFENSE_AUDIT_EXIT code=([0-9]{1,3})", lines[-1])
    if not audit:
        return ()

    def event(message: str) -> Event:
        return Event("defense", message, role, observed_at=observed_at, run_id=audit[1])

    events = [event(f"Route and exposure check {audit[1]}")]
    for line in lines[1:-1] if outcome else lines[1:]:
        if role == "destination":
            if line == "PAPER_DEFENSE_KOLEV_STATUS_ROUTE_UNAVAILABLE scope=destination_loopback":
                events.append(event("Status-page exposure | UNAVAILABLE | no HTTP status from loopback"))
                continue
            status = re.fullmatch(
                r"PAPER_DEFENSE_KOLEV_STATUS_ROUTE_(PASS|REVIEW) status=([1-5][0-9]{2}) scope=destination_loopback",
                line,
            )
            if status and (status[1] == "PASS") == (status[2] in ("403", "404")):
                result = {"403": "forbidden", "404": "route absent"}.get(status[2], "REVIEW")
                events.append(event(f"Status-page exposure | {result} | /server-status HTTP {status[2]} on loopback"))
            continue
        if line == "PAPER_DEFENSE_EVANS_ROUTE_POLICY_PASS approved_hop_counts=3,4 duplicate_domain=denied":
            events.append(event("Same-domain relay concentration | 3- and 4-hop candidates approved, repeated domain denied"))
            continue
        policy_review = re.fullmatch(
            r"PAPER_DEFENSE_EVANS_ROUTE_POLICY_REVIEW case=(three_distinct_domains|four_distinct_domains|duplicate_domain)",
            line,
        )
        if policy_review:
            case = policy_review[1].replace("_", "-")
            events.append(event(f"Same-domain relay concentration | REVIEW | unexpected {case} policy decision"))
            continue
        telemetry = re.fullmatch(
            r"TELEMETRY_PERMISSION_RESULT relay=([CD]1) uid=986 gid=985 status=(RESTRICTED|UNAVAILABLE|REVIEW) "
            r"rapl_paths=([0-9]{1,6}) rapl_readable=([0-9]{1,6}) msr_paths=([0-9]{1,6}) "
            r"msr_readable=([0-9]{1,6}) scope=visible_permission_metadata", line,
        )
        unavailable = re.fullmatch(
            r"TELEMETRY_PERMISSION_RESULT relay=([CD]1) status=UNAVAILABLE "
            r"reason=container_audit_failed scope=visible_permission_metadata", line,
        )
        if unavailable:
            events.append(event(f"Power telemetry access audit | {unavailable[1]} UNAVAILABLE | relay audit failed"))
        elif telemetry:
            relay, status, *counts = telemetry.groups()
            rapl, rapl_readable, msr, msr_readable = map(int, counts)
            visible = rapl + msr
            readable = rapl_readable + msr_readable
            expected = "REVIEW" if readable else "RESTRICTED" if visible else "UNAVAILABLE"
            if rapl_readable <= rapl and msr_readable <= msr and status == expected:
                message = f"{readable}/{visible} visible paths appear readable" if visible else "no telemetry paths visible"
                events.append(event(f"Power telemetry access audit | {relay} {status} | {message}"))
    if outcome is None:
        events.append(event("Awaiting check completion"))
    elif outcome[1] != "0":
        events.append(event(f"Checks stopped with exit {outcome[1]}"))
    return tuple(events)


def parse_ordinary_receipt(lines: object, role: str, observed_at: str) -> tuple[Event, ...]:
    """Read the current comparison run from the existing client VM."""
    if (role != "client" or not isinstance(lines, list) or not 1 <= len(lines) <= 6
            or any(not isinstance(line, str) or len(line) > 256 for line in lines)):
        return ()
    run = re.fullmatch(rf"ORDINARY_SFTP_RUN tag=({_TAG})", lines[0])
    if not run:
        return ()

    def event(message: str) -> Event:
        return Event("ordinary", message, role, observed_at=observed_at, run_id=run[1])

    events = [event(f"Normal SFTP run {run[1]}")]
    if 'ORDINARY_SFTP_PATH_READY source=10.51.0.10 entry=10.51.0.1:17222' in lines:
        events.append(event("VPN OFF | client 10.51.0.10 via ordinary entry 10.51.0.1:17222"))
    shared_hash = 'dbcdddaef42df16c7f85c0261890645f2a19946259e2a2dececcf9dcf9494307'
    if f'ORDINARY_SFTP_HASH_PASS bytes=4194304 sha256={shared_hash}' in lines:
        events.append(Event("transfer", "4,194,304 bytes matched the shared SFTP test file", role,
                            observed_at=observed_at, run_id=run[1]))
    outcome = re.fullmatch(r"ORDINARY_SFTP_EXIT code=([0-9]{1,3})", lines[-1])
    if not outcome:
        events.append(event("Awaiting client transfer result"))
    elif outcome[1] != "0":
        events.append(event(f"Normal SFTP stopped with exit {outcome[1]}"))
    return tuple(events)


def parse_events(text: str, role: str = "") -> list[Event]:
    """Return recognized metadata without passing through raw log text."""

    default_role = role if role in _ROLES else ""
    events = []
    for line in text.split("\n"):
        parsed = _message(line.removesuffix("\r"))
        if parsed is None:
            continue
        message, observed_at = parsed
        event = _parse_message(message, default_role)
        if event is not None:
            events.append(replace(event, observed_at=observed_at) if observed_at else event)
    return events


def _message(line: str) -> tuple[str, str] | None:
    if len(line) > 65_536:
        return None
    if line.startswith("{"):
        try:
            record = json.loads(line)
        except (ValueError, RecursionError):
            return None
        if not isinstance(record, dict) or not isinstance(record.get("MESSAGE"), str):
            return None
        line = record["MESSAGE"]
    if len(line) > 1_024 or not line.isascii() or not line.isprintable():
        return None
    prefix = _ISO_PREFIX.match(line)
    return (line[prefix.end():], prefix[1]) if prefix else (line, "")


def _parse_message(line: str, role: str) -> Event | None:
    if line in _EXACT:
        return _EXACT[line]
    if match := _ROUTE.fullmatch(line):
        endpoint, port, route = match.groups()
        relays = tuple(route.split(","))
        if not 0 < int(port) <= 65_535 or len(set(relays)) != len(relays):
            return None
        direction = "outbound" if endpoint == "client" else "return"
        return Event("route", f"Signed {direction} route via entry {port}", endpoint, direction, relays)
    if match := _HYBRID.fullmatch(line):
        relay, circuit = match.groups()
        return Event("hop", f"{relay} hybrid circuit {circuit} confirmed", role, relays=(relay,))
    if match := _CIRCUIT.fullmatch(line):
        return Event("hop", f"Hybrid circuit {match[1]} confirmed", role)
    if match := _HOP.fullmatch(line):
        direction, relay, circuit = match.groups()
        return Event("hop", f"{relay} mapped to circuit {circuit}", role, direction, (relay,))

    if match := _SFTP_BASELINE.fullmatch(line):
        size, digest = match.groups()
        return Event("transfer", f"VPN OFF SFTP baseline: {int(size):,} bytes, SHA-256 {digest}", role)
    if match := _SFTP_HASH.fullmatch(line):
        endpoint, size, digest = match.groups()
        endpoint = endpoint.lower()
        direction = "return" if endpoint == "client" else "outbound"
        message = f"SFTP {'download' if endpoint == 'client' else 'upload'} verified: "
        return Event("transfer", f"{message}{int(size):,} bytes, SHA-256 {digest}", endpoint, direction)
    if match := _SFTP_OFF.fullmatch(line):
        endpoint, tag, size, digest = match.groups()
        endpoint = endpoint.lower()
        direction = "return" if endpoint == "client" else "outbound"
        verified_hash = f", SHA-256 {digest}" if digest else ""
        return Event(
            "transfer", f"VPN OFF SFTP receipt {tag}: {int(size):,} bytes{verified_hash}",
            endpoint, direction
        )
    if match := _STREAM.fullmatch(line):
        endpoint, sent, received, halves = match.groups()
        return Event(
            "transfer",
            f"Protected SFTP stream: {int(sent):,} sent, {int(received):,} received, "
            f"{halves}/2 authenticated halves closed",
            endpoint
        )
    if match := _STREAM_RETIRE.fullmatch(line):
        return Event("retirement", "SFTP stream retirement sent", match[1])
    if match := _ENDPOINT_TRANSFER.fullmatch(line):
        endpoint, tag = match.groups()
        return Event("transfer", f"Endpoint transfer checks passed for {tag}", endpoint)
    if match := _ENDPOINT_EXIT.fullmatch(line):
        phase, endpoint, status = match.groups()
        label = "Endpoint cleanup" if phase == "CLEANUP" else "Endpoint worker"
        return Event("recovery", f"{label} exited with status {status}", endpoint)
    if match := _SFTP_RESULT.fullmatch(line):
        tag, transfer, cleanup = match.groups()
        receipt_status = "present" if transfer == "True" else "unconfirmed"
        cleanup_status = "verified" if cleanup == "True" else "unverified"
        return Event(
            "transfer", f"Protected SFTP {tag}: endpoint receipts {receipt_status}, cleanup {cleanup_status}"
        )

    if match := _HTTP.fullmatch(line):
        status, size, digest = match.groups()
        return Event(
            "http",
            f"Onion HTTP return verified: HTTP {status}, {int(size):,} body bytes, SHA-256 {digest}",
            "client", "return"
        )
    if match := _HTTP_DESTINATION.fullmatch(line):
        status, size, digest = match.groups()
        return Event(
            "http",
            f"Destination HTTP application ready: HTTP {status}, {int(size):,} bytes, SHA-256 {digest}",
            "destination"
        )
    if match := HTTP_PROOF_CLIENT.fullmatch(line):
        return Event(
            "http", f"Protected HTTP response verified | {int(match['size']):,} body bytes | SHA-256 {match['digest']}",
            "client", "return",
        )
    if HTTP_PROOF_DESTINATION.fullmatch(line):
        return Event("http", "Destination completed the protected HTTP return", "destination", "return")
    for pattern, message in HTTP_PROOF_APP_SOURCE:
        if pattern.fullmatch(line):
            return Event("visibility", message, "destination")
    if match := HTTP_PROOF_ENDPOINT_EXIT.fullmatch(line):
        label = "HTTP endpoint cleanup" if match["phase"] == "CLEANUP" else "HTTP endpoint worker"
        return Event("recovery", f"{label} exited with status {match['status']}", match["endpoint"])
    if match := _HTTP_RECORD.fullmatch(line):
        endpoint, direction, size = match.groups()
        expected_direction = "return" if endpoint == "client" else "outbound"
        if direction != expected_direction:
            return None
        return Event("http", f"HTTP boundary accepted {int(size):,} wire bytes", endpoint, direction)
    if match := _CIRCUIT_SENT.fullmatch(line):
        direction, hops = match.groups()
        return Event("transfer", f"Sender dispatched data over {hops} hops", role, direction)
    if match := _BOUNDARY_READY.fullmatch(line):
        endpoint = match[1]
        direction = "return" if endpoint == "client" else "outbound"
        return Event("boundary", "Boundary authorization ready", endpoint, direction)
    if match := _BOUNDARY_RESTORED.fullmatch(line):
        return Event("recovery", "Boundary readiness restored", match[1])
    if match := _BOUNDARY_LISTEN.fullmatch(line):
        endpoint, address = match.groups()
        expected_address = "10.51.0.10" if endpoint == "client" else "10.52.0.10"
        if address != expected_address:
            return None
        return Event("boundary", f"Boundary listener ready on {address}:17443", endpoint)
    if match := _BOUNDARY_CONNECT.fullmatch(line):
        circuit, result = match.groups()
        outcome = result.lower().replace("_", " ")
        return Event("boundary", f"Circuit {circuit} boundary connection: {outcome}", role)

    if match := _HEALTH.fullmatch(line):
        relay, sequence = match.groups()
        return Event("health", f"Signed health accepted for {relay} at sequence {sequence}", "server", relays=(relay,))
    if match := _STATUS.fullmatch(line):
        code, generation, health, eligible3, eligible4, credentials = match.groups()
        three = "eligible" if eligible3 == "1" else "unavailable"
        four = "eligible" if eligible4 == "1" else "unavailable"
        return Event(
            "control",
            f"Route status {code}, inventory generation {generation}, {health} health records, "
            f"3 hops {three}, 4 hops {four}, {credentials} credentials issued",
            "server"
        )
    if match := _TERMINAL.fullmatch(line):
        circuit, size = match.groups()
        if size is None:
            return Event("transfer", f"Terminal send failed on circuit {circuit}", role)
        return Event("transfer", f"Terminal sent {int(size):,} wire bytes on circuit {circuit}", role)
    if match := _RETIREMENT.fullmatch(line):
        circuit, relay, terminal, allocation, result = match.groups()
        position = "terminal" if terminal == "1" else "intermediate"
        allocation_state = "retired" if allocation == "1" else "unconfirmed"
        outcome = result.lower().replace("_", " ")
        return Event(
            "retirement",
            f"{relay} {position} circuit {circuit}: local retired, "
            f"allocation {allocation_state}, result {outcome}",
            role, relays=(relay,)
        )
    if match := _FORWARD_DENIED.fullmatch(line):
        circuit, result = match.groups()
        reason = result.lower().replace("_", " ")
        return Event("auth", f"Circuit {circuit} forwarding denied: {reason}", role)
    if match := _SSH_SOURCE.fullmatch(line):
        value = match[1]
        if value != "unavailable":
            try:
                value = str(ip_address(value))
            except ValueError:
                return None
        return Event("visibility", f"Destination SSH source: {value}", "destination")
    if match := _CLEANUP.fullmatch(line):
        return Event("recovery", f"Destination proof cleanup verified for {match[1]}", "destination")
    if match := _AUTH_COMMIT.fullmatch(line):
        auth_role, version, allowed = match.groups()
        state = "ALLOW" if allowed == "1" else "DENY"
        return Event("auth", f"{auth_role} authorization version {version}: {state}", "server")
    if match := _BOOT.fullmatch(line):
        return Event("control", f"Persistent control-plane cutover passed for {match[1]} units", "server")
    if match := _FIXTURE_TEST.fullmatch(line):
        return Event("control", f"Repository fixture passed: {match[1]}", role)
    if match := _FIXTURE_RUN.fullmatch(line):
        return Event("control", f"Committed-code reserve fixtures passed at {match[1]}", role)
    return None
