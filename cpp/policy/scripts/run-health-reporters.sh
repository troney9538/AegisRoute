#!/usr/bin/env bash

if [ "$#" -ne 6 ]; then
  printf 'Usage: %s REPORTER POLICY_SOCKET RELAY_LIST REPORTER_ID EPOCH SEQUENCE_DB\n' \
    "$0" >&2
  exit 2
fi

reporter=$1
socket_path=$2
relay_list=$3
reporter_id=$4
epoch=$5
sequence_db=$6

if [ ! -x "$reporter" ] || [ ! -S "$socket_path" ] ||
   [ ! -r "$relay_list" ] || [ ! -f "$sequence_db" ] ||
   [ -z "${AEGIS_REPORTER_KEY_FILE:-}" ]; then
  printf 'Reporter executable, socket, relay list, database, or key configuration unavailable\n' >&2
  exit 2
fi

umask 077
exec 9>>"$sequence_db.report.lock" || exit 2
if ! flock --nonblock 9; then
  printf 'Could not acquire reporter sequence database lock\n' >&2
  exit 2
fi


exec python3 - "$reporter" "$socket_path" "$relay_list" \
  "$reporter_id" "$epoch" "$sequence_db" <<'PYTHON'
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

reporter, policy_socket, relay_list, reporter_id, epoch, sequence_db = sys.argv[1:]
relays = []
failed = False

for line_number, line in enumerate(Path(relay_list).read_text().splitlines(), 1):
    fields = line.split()
    if not fields or fields[0].startswith("#"):
        continue
    if len(fields) != 4:
        print(f"Invalid relay configuration at line {line_number}", file=sys.stderr)
        failed = True
        continue
    relays.append(fields)

if not relays:
    sys.exit("No relay observations configured")

probe_env = dict(os.environ)
probe_env.pop("AEGIS_REPORTER_KEY_FILE", None)

def probe(row):
    relay_id, instance_id, endpoint, pin = row
    result = subprocess.run(
        [reporter, "--probe-only", endpoint, relay_id, instance_id, pin],
        env=probe_env, stdout=subprocess.PIPE, text=True, timeout=15,
    )
    if result.returncode != 0:
        raise ValueError(f"probe exit status {result.returncode}")

    match = re.fullmatch(r"([1-9][0-9]*)\t([0-9]+)\n", result.stdout)
    if match is None:
        raise ValueError("invalid observation output")
    return match.groups()

with ThreadPoolExecutor(max_workers=12) as workers:
    pending = {workers.submit(probe, row): row for row in relays}
    for future in as_completed(pending):
        relay_id, instance_id, _, _ = pending[future]
        try:
            observed, rtt = future.result()
            subprocess.run(
                [reporter, "--submit-observation", policy_socket, relay_id,
                 instance_id, reporter_id, epoch, sequence_db, observed, rtt],
                check=True, timeout=15,
            )
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            print(f"Health report failed for {relay_id}: {error}", file=sys.stderr)
            failed = True

sys.exit(1 if failed else 0)
PYTHON
