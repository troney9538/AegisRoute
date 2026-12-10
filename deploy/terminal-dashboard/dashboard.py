#!/usr/bin/env python3
"""AegisRoute operator dashboard for live status and verified lab receipts."""

import argparse
from collections.abc import Callable
from dataclasses import dataclass
from functools import partial
import json
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time

from dashboard_events import Event, parse_events
from dashboard_live import VM_CLIENT_ACTION_NAME, LiveRole, collect_live


VIEWS = ('client', 'server', 'destination', 'evaluation')
ROOT = Path(__file__).resolve().parent
BOUNDARY = 'aegis-native-boundary.service'
RUNNER_DIR = ROOT
if os.name == 'nt' and not (ROOT / 'Run-AegisRouteProtectedSftp.ps1').is_file():
    RUNNER_DIR = Path(r'C:\workspace')
DEFAULT_DEMO = RUNNER_DIR / 'Run-AegisRouteProtectedSftp.ps1'
ORDINARY_SFTP_DEMO = RUNNER_DIR / 'Run-AegisRouteOrdinarySftp.ps1'
PROTECTED_HTTP_DEMO = RUNNER_DIR / 'Run-AegisRouteProtectedHttp.ps1'
PAPER_DEFENSE_DEMO = RUNNER_DIR / 'Show-AegisRouteLiveDefenses.ps1'
PRIMARY_SFTP_GENERATION = ('-InventoryGeneration', '3')
PRIMARY_SFTP_PEER = (*PRIMARY_SFTP_GENERATION, '-CandidateSha256',
                     'e1babc0e13a27623547433451e36ae6e4a07f666970df17ed97f884e847191d9')
CLIENT_ACTION_FILE = (Path(tempfile.gettempdir()) / 'aegisroute-client-menu-action' if os.name == 'nt'
                      else Path.home() / VM_CLIENT_ACTION_NAME)
NAVIGATION = '[1] Client  [2] Server  [3] Destination  [4] Evaluation  [R] Refresh  [Q] Exit'
ROUTE_EXPOSURE_PANEL = '[ROUTE AND EXPOSURE CHECKS]'
CLIENT_ACTIONS = {
    'v': 'Toggle VPN',
    'n': 'Normal SFTP',
    's': 'Aegis SFTP',
    'h': 'Protected HTTP',
    'd': 'Full Aegis SFTP demo',
    'p': 'Route and exposure checks',
}
ACTION_PANEL = {
    'n': '[NORMAL SFTP EVENTS]',
    'v': '[AEGIS SFTP EVENT FEED]',
    's': '[AEGIS SFTP EVENT FEED]',
    'd': '[AEGIS SFTP EVENT FEED]',
    'h': '[PROTECTED HTTP EVENTS]',
    'p': ROUTE_EXPOSURE_PANEL,
}
ACTION_PHASES = frozenset({'selected', 'running', 'completed', 'failed', 'blocked', 'interrupted'})
VPN_LABELS = {
    'on': 'VPN ON | lab SFTP armed',
    'off': 'VPN OFF | lab SFTP',
    'pending': 'VPN WAITING | lab SFTP',
    'unavailable': 'VPN UNVERIFIED',
}

# These selections show evidence and instructions for operator-run defensive checks.
SCENARIOS = (
    ('Path visibility', 'Tor architecture; Avoiding the Man on the Wire',
     'Compare known ordinary and protected SFTP/HTTP receipts. Record both route directions '
     'and the source visible at the destination application.', {'visibility', 'route', 'http', 'transfer'}),
    ('Passive traffic measurement', 'Murdoch and Danezis; Kwon et al.',
     'Compare timestamps, packet sizes, direction, and capture drops for labeled lab runs '
     'from both mirrored lab links.', set()),
    ('Controlled outage and recovery', 'Borisov et al.; Evans et al.',
     'Use an operator-controlled lab outage. Record route diversity, fail-closed evidence, '
     'outage-to-restoration time, and the return to fresh circuits.', set()),
    ('Route-policy trace review', 'Counter-RAPTOR',
     'Review a recorded routing trace alongside the policy decision. Record the trace scope '
     'and whether it used actual BGP or a lab fixture.', set()),
    ('Service exposure', 'TAKEDOWN2026',
     'Compare expected HTTP status and application reachability from each approved vantage point.',
     {'http'}),
    ('Authentication and key lifecycle', 'Formal Analysis of Signal; ML-KEM timing study',
     'Record confirmation, retirement, revocation or replay decisions, and benign '
     'handshake timing and CPU measurements.', {'hop', 'auth', 'retirement'}),
)


@dataclass(frozen=True)
class Evidence:
    run_id: str
    label: str
    events: tuple[Event, ...]


@dataclass(frozen=True)
class ClientAction:
    key: str
    phase: str
    proof_tag: str = ''

    def display(self) -> str:
        return f'[{self.key.upper()}] {CLIENT_ACTIONS[self.key]} | {self.phase.upper()}'


def read_recorded() -> list[Evidence]:
    with (ROOT / 'recorded-receipts.json').open(encoding='utf-8') as stream:
        runs = json.load(stream)
    return [
        Evidence(run['id'], run['label'], tuple(
            event for role, lines in run['logs'].items()
            for event in parse_events('\n'.join(lines), role)
        ))
        for run in runs
    ]


def live_evidence(live: list[LiveRole]) -> Evidence | None:
    tags = {row.run_id for row in live if row.run_id and row.receipt}
    if len(tags) != 1:
        return None
    tag = tags.pop()
    events = tuple(
        event for row in live if row.run_id == tag
        for event in parse_events(row.receipt, row.role)
    )
    return Evidence(tag, 'Latest VM receipt', events) if events else None


def read_observation(path: Path) -> list[str]:
    with path.open('rb') as stream:
        sample = stream.read(65537)
    if len(sample) > 65536:
        raise ValueError('Observation summary exceeds 64 KiB')
    data = json.loads(sample)
    if not isinstance(data, dict) or data.get('schema') != 'aegis-observation-summary-v1':
        raise ValueError('Expected an AegisRoute observation summary')
    role = data.get('role')
    digest = data.get('metadata_sha256')
    if role not in ('client', 'destination') or not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest):
        raise ValueError('Observation role or digest is invalid')

    def count(key: str) -> int:
        value = data.get(key)
        if type(value) is not int or not 0 <= value < 1 << 63:
            raise ValueError(f'Invalid observation {key}')
        return value

    timing = data.get('inter_arrival_ms')
    if not isinstance(timing, dict):
        raise ValueError('Observation timing is missing')

    def interval(key: str) -> str:
        value = timing.get(key)
        if value is None:
            return 'unavailable'
        if type(value) not in (float, int) or not 0 <= value <= 1e12:
            raise ValueError('Invalid observation interval')
        return f'{value:.3f} ms'

    capture = [
        f'{role.title()} monitor: {count("packets"):,} packets, {count("wire_bytes"):,} wire bytes',
        f'IPv4: {count("ipv4_packets"):,}  IPv6: {count("ipv6_packets"):,}',
        f'Inter-arrival p50: {interval("p50")}  p95: {interval("p95")}',
        f'Observed DNS port 53 packets: {count("dns_port_53_packets"):,}',
        'Scope: one named lab link and capture window.',
        f'Metadata SHA-256: {digest}',
    ]
    run_id = data.get('run_id')
    if isinstance(run_id, str) and re.fullmatch(r'[A-Za-z0-9_-]{1,64}', run_id):
        capture.insert(0, f'Capture run: {run_id}')
    if 'reported_capture_drops' in data:
        loss = data['reported_capture_drops']
        display = 'unavailable' if loss is None else f'{count("reported_capture_drops"):,}'
        capture.insert(-2, f'Reported capture drops: {display}')
    return capture


def state_lines(view: str, live: list[LiveRole]) -> list[str]:
    by_role = {row.role: row for row in live}
    current = by_role.get(view)
    if view == 'evaluation':
        return ['[VM STATUS]'] + [
            f'{role.title()}: {"reachable" if by_role[role].reachable else "unavailable"}'
            for role in VIEWS[:3] if role in by_role
        ] if live else ['[VM STATUS]', 'Live observations unavailable']
    if current is None or not current.reachable:
        return ['[VM STATUS]', f'{view.title()} status unavailable']

    def listener(address: str) -> str:
        if address not in current.listeners:
            return 'unknown'
        return 'listening' if current.listeners[address] else 'closed'

    def service(name: str) -> str:
        return current.services.get(name, 'unknown')

    lines = [f'[VM STATUS]  {current.observed_at}', '']
    if view == 'client':
        server = by_role.get('server')
        ordinary = server.listeners.get('10.51.0.1:17222') if server else None
        ordinary_status = {True: 'listening', False: 'closed', None: 'unknown'}
        return lines + [
            f'Ordinary SFTP entry: {ordinary_status[ordinary]}',
            f'Protected SFTP peer: {listener("127.0.0.1:17222")}',
            f'Boundary readiness: {service(BOUNDARY)}',
        ]
    if view == 'destination':
        return lines + [
            '[INCOMING]', f'Application SSH: {listener("0.0.0.0:22")}',
            f'Local HTTP proof endpoint: {listener("127.0.0.1:18080")}', '',
            '[OUTGOING]', 'Independent return shown below when recorded', '',
            '[HEALTH AND SECURITY]', f'Boundary readiness: {service(BOUNDARY)}',
        ]

    counts = {
        address: sum(current.listeners.get(f'{address}:{port}') is True for port in range(17310, 17322))
        for address in ('10.51.0.1', '10.52.0.1')
    }
    count_label = {addr: f'{count}/12 listening' if f'{addr}:17310' in current.listeners
                   else 'unknown' for addr, count in counts.items()}
    return lines + [
        '[INCOMING]', f'Ordinary SFTP entry: {listener("10.51.0.1:17222")}',
        f'Client entry bank: {count_label["10.51.0.1"]}', '',
        '[OUTGOING AND RETURN]', f'Ordinary SFTP exit: {listener("10.52.0.1:17223")}',
        f'Destination return entry bank: {count_label["10.52.0.1"]}',
        f'Controller RPC client link: {listener("10.51.0.1:17203")}',
        f'Controller RPC destination link: {listener("10.52.0.1:17203")}', '',
        '[HEALTH AND SECURITY]',
        f'Trust publisher: {service("aegisroute-native-trust-publisher.service")}',
        f'Controller: {service("aegisroute-native-live-controller.service")}',
        f'Policy: {service("aegisroute-native-live-policy.service")}',
        f'Health intake: {service("aegisroute-native-live-health-intake.service")}',
        f'Health timer: {service("aegisroute-native-live-health-refresh.timer")}',
    ]


def event_line(event: Event) -> str:
    stamp = f'{event.observed_at}  ' if event.observed_at else ''
    return f'{stamp}{event.role or "lab"}  {event.message}'


def vpn_status(live: list[LiveRole]) -> tuple[str, str]:
    roles = {row.role: row for row in live if row.reachable}
    client = roles.get('client')
    if client is None:
        return 'unavailable', ''
    if client.vpn_state != 'on':
        return client.vpn_state, client.vpn_tag
    server, destination = roles.get('server'), roles.get('destination')
    if server is None or destination is None or not client.vpn_tag:
        return 'pending', client.vpn_tag
    if (server.run_id != client.vpn_tag or destination.run_id != client.vpn_tag or
        not server.proof_active or not destination.proof_active or
        destination.services.get(BOUNDARY) != 'active' or
        destination.listeners.get('10.52.0.10:17443') is not True):
        return 'pending', client.vpn_tag
    auth = server.receipt.splitlines()
    boundary = destination.receipt.splitlines()
    if ('LIVE_ALLOW_WINDOW_ACTIVE' not in auth or 'LIVE_ALLOW_RESTORED_DENY' in auth or
        'SFTP_DESTINATION_ARM_WAITING' not in boundary or
        'BOUNDARY_LISTENER_READY role=destination address=10.52.0.10:17443' in boundary):
        return 'pending', client.vpn_tag
    return 'on', client.vpn_tag


def dashboard_lines(
    view: str, live: list[LiveRole], recorded: list[Evidence], scenario: int,
    observation: list[str] | None = None, client_action: ClientAction | None = None,
):
    current_test = client_action if view == 'server' else None

    def include_run(tag: str, *keys: str) -> bool:
        return current_test is None or (current_test.key in keys and bool(tag) and tag == current_test.proof_tag)

    state = state_lines(view, live)
    recent = live_evidence(live)
    if recent is not None and not include_run(recent.run_id, 'v', 's', 'd'):
        recent = None
    ordinary = [event for row in live if row.reachable for event in row.ordinary_events
                if include_run(event.run_id, 'n')]
    if view == 'server' and live and current_test is None:
        normal_result = next((event.message for event in ordinary if event.kind == 'transfer'), '')
        aegis_result = next((event.message.split(', SHA-256', 1)[0] for event in recent.events
                             if event.kind == 'transfer' and event.role == 'client' and event.direction == 'return'), '') if recent else ''
        state += ['', '[CLIENT SFTP COMPARISON]',
                  f'Normal | {normal_result or "Awaiting a verified download"}',
                  f'Aegis  | {aegis_result or "Awaiting a verified download"}']
    available = ([recent] if recent else []) + (list(reversed(recorded)) if current_test is None else [])
    route_proof = next((run for run in available if any(e.kind == 'route' for e in run.events)), None)
    if route_proof or current_test is None:
        state += ['', '[ROUTE RECEIPT]']
    if route_proof:
        origin = '' if route_proof is recent else 'Recorded '
        state.append(f'{origin}{route_proof.label} {route_proof.run_id}')
        for event in (e for e in route_proof.events if e.kind == 'route'):
            state.append(f'{event.direction.title()}: ' + ' -> '.join(event.relays))
            confirmed = {hop.relays[0] for hop in route_proof.events
                         if hop.kind == 'hop' and hop.role == event.role and hop.relays and not hop.direction}
            visible = [relay for relay in event.relays if relay in confirmed]
            if visible:
                state.append('Hybrid confirmed: ' + ', '.join(visible))
    elif current_test is None:
        state.append('Route receipt unavailable')
    if view == 'evaluation':
        title, papers, method, kinds = SCENARIOS[scenario]
        state += ['', '[SCENARIO]  [ or ] to change', title, papers, '', method]
        state += ['', '[P] Run route and exposure checks', '[T] Run local loopback TLS identity checks',
                  'Controlled outages use the existing operator session.']
    else:
        kinds = {'route', 'hop', 'auth', 'health', 'boundary', 'control',
                 'retirement', 'visibility', 'recovery', 'http', 'transfer'}

    feed = []
    if recent:
        feed.append('[AEGIS SFTP EVENT FEED]')
        feed.append(f'Retained VM receipt {recent.run_id}')
        visible_events = [event for event in recent.events if event.kind in kinds and
                          (view in ('server', 'evaluation') or event.role in ('', view))]
        feed.extend(event_line(event) for event in visible_events[-13:])
        if len(feed) == 2:
            feed.append('No matching events in this receipt')
    elif current_test is None:
        feed.extend(['[AEGIS SFTP EVENT FEED]', 'VM receipt unavailable'])

    defense = [event for row in live if row.reachable for event in row.defense_events
               if include_run(event.run_id, 'p')]
    if defense:
        feed = [ROUTE_EXPOSURE_PANEL, *(event_line(event) for event in defense), '', *feed]
    elif live and view in ('client', 'evaluation'):
        feed = [ROUTE_EXPOSURE_PANEL, 'Press P to collect results from the live lab.', '', *feed]

    http = [row for row in live if row.reachable and row.http_receipt and include_run(row.http_tag, 'h', 'p')]
    if http:
        http_feed = ['[PROTECTED HTTP EVENTS]']
        for row in http:
            events = [event for event in parse_events(row.http_receipt, row.role)
                      if event.kind in ('http', 'auth', 'boundary', 'route', 'recovery', 'visibility')]
            if events:
                http_feed.append(f'{row.role.title()} receipt {row.http_tag}')
                http_feed.extend(event_line(event) for event in events[-4:])
        if len(http_feed) > 1:
            feed = [*http_feed, '', *feed]

    if ordinary:
        feed = ['[NORMAL SFTP EVENTS]', *(event_line(event) for event in ordinary), '', *feed]

    if current_test is not None:
        if not feed:
            if current_test.phase in ('failed', 'blocked', 'interrupted'):
                feed.append('No VM receipt for this action')
            else:
                feed.append('Waiting for the current test receipt')
        return state, ['[CURRENT CLIENT TEST]', current_test.display(), '', *feed]

    if view == 'server':
        live_health = [event for row in live if row.role == 'server'
                       for event in parse_events(row.activity, row.role)
                       if event.kind == 'health']
        if live_health:
            feed += ['', '[RECENT SIGNED HEALTH]']
            feed.extend(event_line(event) for event in live_health[-5:])

    if view == 'evaluation' and scenario == 1:
        feed += ['', '[LAB LINK OBSERVATION]']
        if observation:
            feed.extend(observation)
        else:
            feed.append('No packet-measurement artifact loaded for this scenario')
        return state, feed

    feed += ['', '[RECORDED PROOFS]']
    for run in reversed(recorded):
        evidence = [event for event in run.events if event.kind in kinds and
                    event.kind in ('http', 'transfer', 'visibility', 'recovery', 'control', 'auth') and
                    (view in ('server', 'evaluation') or event.role in ('', view))]
        if evidence:
            feed.append(f'{run.label} {run.run_id}')
            feed.extend(event_line(event) for event in evidence[:3])
    if view == 'evaluation' and feed[-1] == '[RECORDED PROOFS]':
        feed.append('No matching experiment result recorded')
    return state, feed


def wrapped(lines: list[str], width: int) -> list[str]:
    return [piece for line in lines for piece in (textwrap.wrap(line, width=width) if line else [''])]


def write_client_action(command: str, phase: str = 'selected', proof_tag: str = '') -> bool:
    """Share the selected demo action with the other local dashboard window."""
    if (command not in CLIENT_ACTIONS or phase not in ACTION_PHASES
            or (proof_tag and not re.fullmatch(r'[a-f0-9]{12}', proof_tag))):
        return False
    staged = None
    try:
        with tempfile.NamedTemporaryFile(dir=CLIENT_ACTION_FILE.parent, prefix='aegisroute-action-',
                                         delete=False) as stream:
            staged = Path(stream.name)
            stream.write(' '.join(field for field in (command, phase, proof_tag) if field).encode('ascii'))
        staged.replace(CLIENT_ACTION_FILE)
    except OSError:
        if staged is not None:
            try:
                staged.unlink(missing_ok=True)
            except OSError:
                pass
        return False
    return True


def parse_client_action(value: str) -> ClientAction | None:
    fields = value.split(' ')
    if (len(fields) in (2, 3) and fields[0] in CLIENT_ACTIONS and fields[1] in ACTION_PHASES
            and (len(fields) == 2 or re.fullmatch(r'[a-f0-9]{12}', fields[2]))):
        return ClientAction(*fields)
    return None


def read_client_action() -> ClientAction | None:
    try:
        if CLIENT_ACTION_FILE.is_symlink() or not CLIENT_ACTION_FILE.is_file():
            return None
        with CLIENT_ACTION_FILE.open('rb') as stream:
            return parse_client_action(stream.read(32).decode('ascii'))
    except (OSError, UnicodeError):
        return None


def prioritize_panel(lines: list[str], panel: str) -> list[str]:
    if panel not in lines:
        return lines
    start = lines.index(panel)
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith('[')), len(lines))
    return [*lines[start:end], *lines[:start], *lines[end:]]


def dashboard_body(state: list[str], feed: list[str], width: int, rows: int | None) -> list[str]:
    if width >= 96:
        left_width = (width - 3) * 42 // 100
        left = wrapped(state, left_width)
        right = wrapped(feed, width - left_width - 3)
        count = max(len(left), len(right))
        if rows is not None:
            count = min(count, rows)
        body = []
        for row in range(count):
            a = left[row] if row < len(left) else ''
            b = right[row] if row < len(right) else ''
            body.append(f'{a:<{left_width}} | {b}')
        return body
    if rows is None:
        return wrapped(state + [''] + feed, width)
    left = wrapped(state, width)[:max(0, (rows - 1) // 2)]
    right = wrapped(feed, width)[:max(0, rows - len(left) - 1)]
    return [*left, '', *right][:rows]


def show(view: str, live: list[LiveRole], recorded: list[Evidence], scenario: int,
         observation: list[str] | None = None, client_action: ClientAction | None = None,
         *, fixed: bool = False, interactive: bool = False, note: str = '') -> None:
    terminal = shutil.get_terminal_size((108, 30))
    width = max(1, min(168, terminal.columns - 1)) if fixed else max(40, min(168, terminal.columns))
    state, feed = dashboard_lines(view, live, recorded, scenario, observation, client_action)
    title = [f'AEGISROUTE  /  {view.upper()}', '=' * width]
    footer: list[str] = []
    if view in ('client', 'server'):
        state_name, _ = vpn_status(live)
        footer.extend(['', f'[CLIENT VPN] {VPN_LABELS[state_name]}'])
        if client_action is not None:
            footer.append(f'[LAST CLIENT ACTION] {client_action.display()}')
        elif fixed:
            footer.append('[CLIENT ACTION] Ready')
    if view == 'client':
        controls = [f'[{key.upper()}] {name}' for key, name in CLIENT_ACTIONS.items()]
        controls.append('[O] Operator PowerShell')
        row = ''
        for control in controls:
            if row and len(row) + len(control) + 2 > width:
                footer.append(row)
                row = ''
            row = f'{row}  {control}' if row else control
        footer.append(row)
    if note and not fixed:
        footer.append(note)
    if fixed:
        note_rows = wrapped([note], width)[:2]
        footer.extend([*note_rows, *([''] * (2 - len(note_rows)))])
        if interactive:
            footer.extend(['', NAVIGATION])
        else:
            footer.append('[Ctrl+C] Exit')
        if view == 'server':
            state = prioritize_panel(state, '[CLIENT SFTP COMPARISON]')
        if client_action is not None and view != 'server':
            feed = prioritize_panel(feed, ACTION_PANEL[client_action.key])
        footer = wrapped(footer, width)
        rows = max(0, terminal.lines - len(title) - len(footer) - 2)
        body = dashboard_body(state, feed, width, rows)
        body.extend([''] * (rows - len(body)))
        frame = title + body + footer
        sys.stdout.write('\x1b[H' + '\x1b[K\n'.join(frame) + '\x1b[K\x1b[J\n')
        sys.stdout.flush()
    else:
        body = dashboard_body(state, feed, width, None)
        print('\n'.join([*title, *body, *wrapped(footer, width)]))


def powershell() -> str | None:
    return shutil.which('pwsh') or shutil.which('powershell')


def run_menu_process(command: list[str], progress: Callable[[str], None] | None,
                     *, separate_console: bool = False) -> int:
    if progress is not None:
        progress('running')
    try:
        options = {'creationflags': subprocess.CREATE_NEW_CONSOLE} if separate_console else {}
        result = subprocess.run(command, check=False, **options)
    except KeyboardInterrupt:
        if progress is not None:
            progress('interrupted')
        raise
    except OSError:
        if progress is not None:
            progress('failed')
        raise
    if progress is not None:
        progress('completed' if result.returncode == 0 else 'failed')
    return result.returncode


def presentation_demo(runner: Path, *arguments: str, progress: Callable[[str], None] | None = None,
                      separate_console: bool = False) -> str:
    shell = powershell()
    if not shell or not runner.is_file():
        return f'Presentation runner unavailable: {runner}'
    if not separate_console:
        print('Starting the presentation runner. Use its VM prompts.', flush=True)
    try:
        exit_code = run_menu_process([shell, '-NoProfile', '-File', str(runner.resolve()), *arguments], progress,
                                     separate_console=separate_console)
    except OSError:
        return 'Unable to start the presentation runner'
    return f'Presentation runner exit={exit_code}. Receipt refreshed from the VMs.'


def run_selector(runner: Path, action: str, tag: str, *arguments: str,
                 progress: Callable[[str], None] | None = None, separate_console: bool = False) -> str:
    shell = powershell()
    if not shell or not runner.is_file():
        return f'VPN proof runner unavailable | {runner}'
    if action not in ('Arm', 'Transfer', 'Stop') or not re.fullmatch(r'[0-9a-f]{12}', tag):
        raise ValueError('Invalid VPN proof action or tag')
    try:
        exit_code = run_menu_process([
            shell, '-NoProfile', '-File', str(runner.resolve()),
            '-RunnerAction', action, '-ProofTag', tag, *arguments,
        ], progress, separate_console=separate_console)
    except OSError:
        return 'Unable to start the VPN proof runner'
    return f'{action} exited with status {exit_code}. Resampling the VM state.'


def run_identity_fixture() -> str:
    try:
        result = subprocess.run(
            [sys.executable, '-B', str(ROOT / 'verify_endpoint_identity.py')],
            check=False,
        )
    except OSError:
        return 'Unable to start the TLS identity fixture'
    return f'TLS identity fixture exited with status {result.returncode} | loopback only'


def read_client_key() -> str:
    if os.name != 'nt':
        import termios
        import tty

        fd = sys.stdin.fileno()
        settings = termios.tcgetattr(fd)
        try:
            tty.setcbreak(fd)
            ready, _, _ = select.select([sys.stdin], [], [], 3)
            return sys.stdin.read(1).strip().lower() if ready else ''
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, settings)

    import msvcrt

    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        if msvcrt.kbhit():
            key = msvcrt.getwch()
            if key in ('\0', '\xe0'):
                msvcrt.getwch()
                return ''
            return key.strip().lower()
        time.sleep(0.05)
    return ''


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--view', choices=VIEWS, default='client')
    parser.add_argument('--recorded', action='store_true', help='Use bundled verified receipts without probing VMs')
    parser.add_argument('--observation', type=Path, help='Load an evaluation VM observation summary JSON')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--once', action='store_true', help='Render once and exit')
    mode.add_argument('--watch', type=int, metavar='SECONDS', help='Refresh the current view every 5 seconds or more')
    parser.add_argument('--plain', action='store_true', help='Use scrolling output and same-window prompts')
    parser.add_argument('--demo-runner', type=Path, default=DEFAULT_DEMO)
    args = parser.parse_args()
    if args.watch is not None and args.watch < 5:
        parser.error('--watch must be at least 5 seconds')

    recorded = read_recorded()
    observation = None
    if args.observation:
        try:
            observation = read_observation(args.observation)
        except (OSError, ValueError) as error:
            parser.error(str(error))
    view = args.view
    scenario = 1 if observation else 0
    note = ''
    last_arm_tag = ''
    action_tag = ''
    transition_note = ''
    client_action: ClientAction | None = None
    fixed_screen = False

    def update_client_action(key: str, phase: str) -> None:
        nonlocal client_action, fixed_screen
        client_action = ClientAction(key, phase, action_tag)
        shared = args.recorded or write_client_action(key, phase, action_tag)
        if fixed_screen and os.name != 'nt' and phase == 'running':
            print('\x1b[?1049l', end='', flush=True)
            fixed_screen = False
        if fixed_screen:
            prompt = (transition_note or 'Use the separate VM console for prompts.') if phase == 'running' else ''
            if not shared:
                prompt = 'Unable to show this action in the server window.'
            show(view, live, recorded, scenario, observation, client_action, fixed=True,
                 interactive=True, note=prompt)
        else:
            print(client_action.display(), flush=True)
            if not shared:
                print('Unable to show this action in the server window.', flush=True)

    try:
        while True:
            live = [] if args.recorded else collect_live()
            live_client_menu = (view == 'client' and not args.recorded and not args.once and
                                not args.watch and sys.stdin.isatty() and sys.stdout.isatty())
            terminal = shutil.get_terminal_size((108, 30))
            use_fixed_screen = (not args.plain and terminal.columns >= 44 and terminal.lines >= 18
                                and ((args.watch and sys.stdout.isatty()) or live_client_menu))
            if use_fixed_screen != fixed_screen:
                print('\x1b[?1049h' if use_fixed_screen else '\x1b[?1049l', end='', flush=True)
                fixed_screen = use_fixed_screen
            separate_console = fixed_screen and os.name == 'nt'
            selected = client_action if view == 'client' else None
            if selected is None and not args.recorded and view in ('client', 'server'):
                if os.name != 'nt' and view == 'server':
                    selected = next((parse_client_action(row.client_action) for row in live if row.role == 'client'), None)
                else:
                    selected = read_client_action()
            show(view, live, recorded, scenario, observation, selected, fixed=fixed_screen,
                 interactive=live_client_menu, note=note)
            if args.once:
                return 0
            if args.watch:
                time.sleep(args.watch)
                continue
            if not fixed_screen:
                print(f'\n{NAVIGATION}')
            if live_client_menu:
                print('Select: ', end='', flush=True)
                command = read_client_key()
                if not command:
                    continue
            else:
                command = input('Select: ').strip().lower()
            note = ''
            action_tag = ''
            transition_note = ''
            progress = None
            if view == 'client' and command in CLIENT_ACTIONS:
                action_tag = secrets.token_hex(6)
                progress = partial(update_client_action, command)
                progress('selected')
            runner_options = {'progress': progress, 'separate_console': separate_console}

            def transition_progress(phase: str) -> None:
                if progress is not None and phase != 'completed':
                    progress(phase)

            switch_options = {'progress': transition_progress, 'separate_console': separate_console}
            if view == 'client' and command in CLIENT_ACTIONS and not args.recorded:
                live = collect_live()
                state, tag = vpn_status(live)
                if state == 'off':
                    last_arm_tag = ''
                # A waiting or transferring SFTP proof is left for explicit VPN control.
                if command in ('n', 'h', 'p', 'd') and state == 'on':
                    transition_note = 'Switching the SFTP VPN off before starting this test.'
                    run_selector(args.demo_runner, 'Stop', tag, **switch_options)
                    live = collect_live()
                    transition_note = ''
                    if vpn_status(live)[0] != 'off':
                        note = 'VPN OFF could not be verified. The test did not start.'
                        progress('blocked')
                        continue
                    last_arm_tag = ''
            if command == 'q':
                return 0
            if command in ('1', '2', '3', '4'):
                view = VIEWS[int(command) - 1]
            elif command in ('[', ']') and view == 'evaluation':
                scenario = (scenario + (1 if command == ']' else -1)) % len(SCENARIOS)
            elif command == 't' and view == 'evaluation':
                note = run_identity_fixture()
            elif (command == 'p' and view in ('client', 'evaluation')) or (command == 'h' and view == 'client'):
                if args.recorded:
                    note = 'Protected HTTP and paper checks need live mode.'
                elif vpn_status(live)[0] in ('on', 'pending'):
                    note = 'Stop the armed SFTP proof before starting the HTTP and paper checks.'
                else:
                    proof_args = ('-ProofTag', action_tag) if action_tag else ()
                    if command == 'p':
                        note = presentation_demo(PAPER_DEFENSE_DEMO, '-RunHttpProof', *proof_args, **runner_options)
                    else:
                        note = presentation_demo(PROTECTED_HTTP_DEMO, *proof_args, **runner_options)
            elif command == 'v' and view == 'client':
                state, tag = vpn_status(live)
                if args.recorded:
                    note = 'VPN controls need live mode. Run again without --recorded.'
                elif state == 'off':
                    last_arm_tag = action_tag
                    note = run_selector(args.demo_runner, 'Arm', last_arm_tag, *PRIMARY_SFTP_PEER, **runner_options)
                elif tag or last_arm_tag:
                    action_tag = tag or last_arm_tag
                    note = run_selector(args.demo_runner, 'Stop', action_tag, **runner_options)
                else:
                    note = 'VPN state unverified. Check the client VM connection and refresh.'
            elif command == 'n' and view == 'client':
                if args.recorded or vpn_status(live)[0] != 'off':
                    note = 'Normal SFTP needs the verified VPN OFF state in live mode.'
                else:
                    note = presentation_demo(ORDINARY_SFTP_DEMO, '-ProofTag', action_tag, **runner_options)
            elif command == 's' and view == 'client':
                state, tag = vpn_status(live)
                if state == 'off' and not args.recorded:
                    last_arm_tag = action_tag
                    transition_note = 'Arming the SFTP VPN before the transfer.'
                    run_selector(args.demo_runner, 'Arm', action_tag, *PRIMARY_SFTP_PEER, **switch_options)
                    live = collect_live()
                    transition_note = ''
                    state, tag = vpn_status(live)
                    if state != 'on' or tag != action_tag:
                        note = 'The new VPN selector could not be verified. The transfer did not start.'
                        progress('blocked')
                        continue
                if state == 'on':
                    action_tag = tag
                    note = run_selector(args.demo_runner, 'Transfer', tag, *PRIMARY_SFTP_GENERATION, **runner_options)
                else:
                    note = 'Wait for a verified VPN state before sending protected SFTP.'
            elif command == 'd' and view == 'client':
                state, _ = vpn_status(live)
                if state in ('on', 'pending'):
                    note = 'Use S for the armed transfer or V to stop the current run.'
                elif args.recorded:
                    note = 'Presentation demo needs live mode. Run again without --recorded.'
                elif state == 'off':
                    note = presentation_demo(args.demo_runner, *PRIMARY_SFTP_PEER, '-VerifyDestinationSource',
                                             '-ProofTag', action_tag,
                                             **runner_options)
                else:
                    note = 'Confirm VPN OFF before starting a new presentation run.'
            elif command == 'o' and view == 'client':
                shell = powershell()
                if shell:
                    run_menu_process([shell, '-NoLogo', '-NoProfile'], None, separate_console=separate_console)
                else:
                    note = 'PowerShell unavailable'
            if progress is not None and client_action is not None and client_action.phase == 'selected':
                progress('blocked')
    except (EOFError, KeyboardInterrupt):
        return 0
    finally:
        if fixed_screen:
            print('\x1b[?1049l', end='', flush=True)


if __name__ == '__main__':
    raise SystemExit(main())
