#!/usr/bin/env python3
"""Collect and summarize metadata from a dedicated AegisRoute lab mirror."""

import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
from decimal import Decimal
import hashlib
import io
import ipaddress
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile


LINKS = {
    "client": (ipaddress.IPv4Network("10.51.0.0/24"), ipaddress.IPv4Address("10.51.0.10")),
    "destination": (ipaddress.IPv4Network("10.52.0.0/24"), ipaddress.IPv4Address("10.52.0.10")),
}
FIELDS = (
    "frame.time_epoch", "frame.len", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
    "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
)
COLUMNS = ("timestamp_epoch", "wire_bytes", "source", "destination", "protocol",
           "source_port", "destination_port", "direction")
MARKER = "aegis-observation-tsv-v1"
SUMMARY_SCHEMA = "aegis-observation-summary-v1"
MAX_SECONDS = 120
MAX_FRAMES = 50_000
MAX_FILE_BYTES = 16_000_000
IFNAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}")
MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")
RUN_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}")
EPOCH = re.compile(r"[0-9]{1,12}(?:\.[0-9]{1,9})?")
LIMITATIONS = (
    "Only the selected lab mirror and bounded capture window are represented.",
    "Port 53 observations do not identify DNS content or encrypted DNS.",
    "IPv6 direction is unknown without verified endpoint address attribution.",
    "Packet timing and size alone do not prove anonymity, recovery, or no leakage.",
)


def bounded_int(value, maximum, minimum=0):
    if re.fullmatch(r"[0-9]{1,10}", value) is None:
        raise ValueError("invalid numeric metadata")
    result = int(value)
    if not minimum <= result <= maximum:
        raise ValueError("numeric metadata outside limits")
    return result


def observation_header(role, interface, mac, started, seconds, frames, run_id):
    if role not in LINKS or not IFNAME.fullmatch(interface) or not MAC.fullmatch(mac):
        raise ValueError("invalid lab role or monitor identity")
    if started.tzinfo is None or started.utcoffset().total_seconds() != 0:
        raise ValueError("observation timestamp must be UTC")
    bounded_int(str(seconds), MAX_SECONDS, 1)
    bounded_int(str(frames), MAX_FRAMES, 1)
    if run_id and not RUN_ID.fullmatch(run_id):
        raise ValueError("invalid run identifier")
    return MARKER, role, interface, mac, started.isoformat(), str(seconds), str(frames), run_id


def observation_row(role, timestamp, size, source, destination, protocol, sport, dport):
    if not EPOCH.fullmatch(timestamp):
        raise ValueError("invalid packet timestamp")
    bounded_int(size, 262_144, 1)
    direction = "unknown"
    if source or destination:
        src, dst = ipaddress.ip_address(source), ipaddress.ip_address(destination)
        if src.version != dst.version:
            raise ValueError("mixed address families in one packet")
        network, endpoint = LINKS[role]
        if src.version == 4:
            if src not in network and dst not in network:
                raise ValueError("packet outside the selected IPv4 lab segment")
            direction = ("from-endpoint" if src == endpoint else
                         "to-endpoint" if dst == endpoint else "other")
        source, destination = str(src), str(dst)
    if protocol not in {"tcp", "udp", "other"} or (protocol == "other" and (sport or dport)):
        raise ValueError("invalid transport metadata")
    sport, dport = (str(bounded_int(port, 65_535)) if port else "" for port in (sport, dport))
    return timestamp, size, source, destination, protocol, sport, dport, direction


def decode_fields(role, content, limit):
    for i, line in enumerate(content.splitlines()):
        if i >= limit:
            raise ValueError("capture exceeded the configured frame limit")
        fields = line.split("\t")
        if len(fields) != len(FIELDS):
            raise ValueError("unexpected field count from tshark")
        stamp, length, v4src, v4dst, v6src, v6dst, tcp_s, tcp_d, udp_s, udp_d = fields
        addresses = ("", "")
        if not (v4src or v4dst) and v6src and v6dst:
            addresses = (v6src, v6dst)
        if not (v6src or v6dst) and v4src and v4dst:
            addresses = (v4src, v4dst)
        transport = ("other", "", "")
        if addresses != ("", ""):
            if tcp_s and tcp_d and not (udp_s or udp_d):
                transport = ("tcp", tcp_s, tcp_d)
            if udp_s and udp_d and not (tcp_s or tcp_d):
                transport = ("udp", udp_s, udp_d)
        yield observation_row(role, stamp, length, *addresses, *transport)


def local_json(command):
    result = subprocess.run(command, capture_output=True, check=True, timeout=5)
    return json.loads(result.stdout)


def verify_monitor(interface, expected_mac):
    if not sys.platform.startswith("linux"):
        raise ValueError("live collection requires the Linux lab VM")
    if not IFNAME.fullmatch(interface) or not MAC.fullmatch(expected_mac):
        raise ValueError("invalid interface or expected MAC address")
    devices = local_json(["ip", "-j", "address", "show", "dev", interface])
    if len(devices) != 1:
        raise ValueError("expected exactly one selected monitor interface")
    device = devices[0]
    if (device.get("ifname") != interface or device.get("link_type") != "ether"
            or device.get("address", "").lower() != expected_mac
            or device.get("addr_info") != [] or device.get("master")
            or "UP" not in device.get("flags", [])):
        raise ValueError("monitor must be up, unnumbered, unbridged Ethernet with the expected MAC")
    for family in ("-4", "-6"):
        if local_json(["ip", "-j", family, "route", "show", "table", "all", "dev", interface]):
            raise ValueError("monitor must have no IPv4 or IPv6 routes")


def capture_metadata(role, interface, expected_mac, duration, limit):
    verify_monitor(interface, expected_mac)
    network, _ = LINKS[role]
    capture = ["dumpcap", "-q", "-i", interface, "-a", f"duration:{duration}", "-c", str(limit),
               "-f", f"(ip and net {network}) or ip6", "-s", "192", "-w", "-"]
    decode = ["tshark", "-n", "-r", "-", "-T", "fields", "-E", "separator=/t",
              "-E", "occurrence=f"]
    for field in FIELDS:
        decode.extend(("-e", field))
    # The bounded capture travels through a pipe. The operator's output file
    # receives only fields validated by decode_fields().
    with tempfile.TemporaryFile() as diagnostic:
        with subprocess.Popen(capture, stdout=subprocess.PIPE, stderr=diagnostic) as process:
            try:
                result = subprocess.run(decode, stdin=process.stdout, capture_output=True,
                                        timeout=duration + 15, check=False)
                process.stdout.close()
                status = process.wait(timeout=5)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)
        diagnostic.seek(0)
        clean_diagnostic = diagnostic.read(8192).decode("utf-8", errors="replace")
    if status or result.returncode:
        error = clean_diagnostic if status else result.stderr[:8192].decode("utf-8", errors="replace")
        error = " ".join("".join(c if c.isprintable() or c.isspace() else " " for c in error).split())
        raise ValueError(f"passive capture failed (dumpcap {status}, tshark {result.returncode}): {error[:500]}")
    drops = re.search(r"Packets (?:received/dropped[^:\r\n]*: *[0-9]+/|dropped: *)\s*([0-9]+)",
                      clean_diagnostic, re.IGNORECASE)
    return result.stdout.decode("ascii"), int(drops[1]) if drops else None


def write_capture(path, header, rows, dropped):
    with path.open("x", encoding="ascii", newline="") as handle:
        writer = csv.writer(handle, delimiter="\t", lineterminator="\n")
        writer.writerow((*header, "unknown" if dropped is None else str(dropped)))
        writer.writerow(COLUMNS)
        writer.writerows(rows)


def summarize(path):
    with path.open("rb") as handle:
        data = handle.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise ValueError("metadata file exceeds size bound")
    reader = csv.reader(io.StringIO(data.decode("ascii")), delimiter="\t")
    header = next(reader, ())
    if len(header) != 9 or header[0] != MARKER or tuple(next(reader, ())) != COLUMNS:
        raise ValueError("unexpected observation metadata schema")
    _, role, interface, mac, started, seconds, limit, run_id, dropped = header
    frames_limit = bounded_int(limit, MAX_FRAMES, 1)
    seconds_limit = bounded_int(seconds, MAX_SECONDS, 1)
    observation_header(role, interface, mac, datetime.fromisoformat(started),
                       seconds_limit, frames_limit, run_id)
    reported_drops = None if dropped == "unknown" else bounded_int(dropped, 2_147_483_647)
    timestamps = []
    directions = Counter()
    endpoint_pairs = Counter()
    families = Counter()
    total_bytes = dns_packets = reversals = 0
    for row in reader:
        if len(timestamps) >= frames_limit or len(row) != len(COLUMNS):
            raise ValueError("metadata row count exceeds frame limit or row shape is invalid")
        timestamp, size, src, dst, _, sport, dport, direction = observation_row(role, *row[:-1])
        if direction != row[-1]:
            raise ValueError("metadata direction contradicts lab endpoints")
        epoch = Decimal(timestamp)
        reversals += bool(timestamps and epoch < timestamps[-1])
        timestamps.append(epoch)
        total_bytes += int(size)
        dns_packets += "53" in (sport, dport)
        directions[direction] += 1
        if src:
            families[ipaddress.ip_address(src).version] += 1
            endpoint_pairs[(src, dst)] += 1
    timestamps.sort()
    deltas = sorted((right - left) * 1000 for left, right in zip(timestamps, timestamps[1:]))

    def percentile(rank):
        if not deltas:
            return None
        index = (rank * len(deltas) + 99) // 100 - 1
        return float(deltas[index])

    return {
        "schema": SUMMARY_SCHEMA, "role": role, "interface": interface, "mac": mac,
        "started_utc": started, "run_id": run_id or None, "seconds_limit": seconds_limit,
        "frames_limit": frames_limit, "packets": len(timestamps), "wire_bytes": total_bytes,
        "ipv4_packets": families[4], "ipv6_packets": families[6],
        "unparsed_packets": len(timestamps) - families[4] - families[6],
        "direction_packets": dict(directions),
        "endpoint_pairs": [{"source": src, "destination": dst, "packets": count}
                           for (src, dst), count in endpoint_pairs.most_common(12)],
        "inter_arrival_ms": {"samples": len(deltas), "p50": percentile(50), "p95": percentile(95)},
        "dns_port_53_packets": dns_packets, "capture_order_reversals": reversals,
        "reported_capture_drops": reported_drops, "metadata_sha256": hashlib.sha256(data).hexdigest(),
        "limitations": list(LIMITATIONS),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    capture = subparsers.add_parser("capture", help="observe an isolated lab mirror")
    capture.add_argument("--role", choices=LINKS, required=True)
    capture.add_argument("--interface", required=True)
    capture.add_argument("--expected-mac", required=True)
    capture.add_argument("--isolated-monitor", action="store_true", required=True,
                         help="confirm this vNIC is on the selected private lab switch")
    capture.add_argument("--seconds", type=int, default=20)
    capture.add_argument("--frames", type=int, default=10_000)
    capture.add_argument("--run-id", default="")
    capture.add_argument("--output", type=Path, required=True)
    summary = subparsers.add_parser("summarize", help="summarize a saved metadata TSV")
    summary.add_argument("capture", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "capture":
            if args.output.exists():
                raise ValueError("output already exists")
            mac = args.expected_mac.lower().replace("-", ":")
            header = observation_header(args.role, args.interface, mac, datetime.now(timezone.utc),
                                        args.seconds, args.frames, args.run_id)
            wire, dropped = capture_metadata(args.role, args.interface, mac, args.seconds, args.frames)
            rows = list(decode_fields(args.role, wire, args.frames))
            write_capture(args.output, header, rows, dropped)
            report = summarize(args.output)
        else:
            report = summarize(args.capture)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"observe_lab: {error}\n")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
