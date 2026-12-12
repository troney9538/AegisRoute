#!/usr/bin/env python3
"""Renew the existing Generation 3 lab health reporter without resetting replay state."""

import argparse
from contextlib import ExitStack, closing
from datetime import datetime, timezone
import fcntl
import os
from pathlib import Path
import pwd
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
import time
from typing import NamedTuple


CONFIG = Path("/etc/aegisroute/native-live-routes-v1")
STATE = Path("/var/lib/aegis-control/native-live-routes-v1")
PUBLICATION = Path("/etc/aegisroute/native-trust/publication-http-v2.conf")
AUTHORIZATION = Path("/var/lib/aegis-control/native-trust-publication/authorization.db")
LOCKS = (Path("/run/aegisroute-native-control-boot.lock"),
         Path("/run/aegis-sftp-live-authorization.lock"))
REPORTER = "aegisroute-live-reporter-v1"
PRIMARY = {f"{domain}{index}" + ("-STAGED" if domain in "AB" else "")
           for domain in "ABCD" for index in range(1, 4)}
EXISTING_SCOPES = (PRIMARY, PRIMARY | {"E1", "F1"})
ROLES = ("policy", "controller")
CONTROL_ID = 10001
HOUR_MS = 60 * 60 * 1000
VALIDITY_MS = 24 * HOUR_MS
RENEW_WITHIN_MS = 12 * HOUR_MS


class RenewalBlocked(Exception):
    pass


class Credential(NamedTuple):
    version: bytes
    begins: int
    expires: int
    keys: tuple
    relays: set


def require(condition, message):
    if not condition:
        raise RenewalBlocked(message)


def protected_file(path, owner):
    meta = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISREG(meta.st_mode)
            and meta.st_uid == owner and meta.st_nlink == 1 and not meta.st_mode & 0o022,
            f"unexpected metadata for {path}")
    return meta


def root_config(path):
    protected_file(path, 0)
    with path.open("rb") as stream:
        contents = stream.read(65537)
    require(0 < len(contents) <= 65536, f"unexpected size for {path}")
    return contents.decode("ascii").splitlines()


def connect(path, mode):
    meta = protected_file(path, CONTROL_ID)
    if path == AUTHORIZATION:
        parent = path.parent.lstat()
        require(stat.S_IMODE(meta.st_mode) == 0o600 and parent.st_uid == CONTROL_ID and
                stat.S_ISDIR(parent.st_mode) and stat.S_IMODE(parent.st_mode) == 0o700,
                "unexpected live authorization database or directory permissions")
    database = sqlite3.connect(path.as_uri() + "?mode=" + mode, uri=True, timeout=3)
    database.execute("PRAGMA trusted_schema=OFF")
    return database


def take_lock(stack, path, check):
    try:
        flags = os.O_RDONLY if check else os.O_RDONLY | os.O_CREAT
        descriptor = os.open(path, flags | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
    except FileNotFoundError:
        if check:
            return
        raise
    stack.callback(os.close, descriptor)
    opened, named = os.fstat(descriptor), path.lstat()
    require(stat.S_ISREG(opened.st_mode) and opened.st_uid == opened.st_gid == 0
            and opened.st_nlink == 1 and stat.S_IMODE(opened.st_mode) in (0o600, 0o640, 0o644)
            and (opened.st_dev, opened.st_ino) == (named.st_dev, named.st_ino),
            f"unexpected lock metadata for {path}")
    fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)


def check_deployment():
    settings = root_config(PUBLICATION)
    require([line for line in settings if line.startswith("generation=")] == ["generation=3"]
            and [line for line in settings if line.startswith("relay_count=")] == ["relay_count=12"]
            and [line for line in settings if line.startswith("authorization_database=")]
            == [f"authorization_database={AUTHORIZATION}"],
            "expected Generation 3 publication with 12 relays")
    reserve = CONFIG / "reserve-window.conf"
    require(not reserve.exists() and not reserve.is_symlink(), "reserve approval window is present")
    relays = [line.split()[0] for line in root_config(CONFIG / "relay-list")
              if line.strip() and not line.lstrip().startswith("#")]
    require(len(relays) == len(PRIMARY) and set(relays) == PRIMARY,
            "health reporter relay list differs from the Generation 3 primary set")


def check_deny():
    with closing(connect(AUTHORIZATION, "ro")) as db:
        require(db.execute("PRAGMA journal_mode").fetchone() == ("delete",),
                "live authorization database must use the DELETE journal")
        db.execute("BEGIN")
        identity = db.execute("SELECT id,generation FROM native_authorization_identity").fetchall()
        rows = db.execute("SELECT role,allowed,expires_at FROM native_authorization").fetchall()
        require(identity == [(1, (3).to_bytes(8, "big"))]
                and sorted(rows) == [(role, 0, 0) for role in ("client", "edge", "exit", "http_return")],
                "expected Generation 3 with all four application roles at DENY")


def read_credential(db, version):
    row = db.execute("""
        SELECT not_before_ms,not_after_ms,ed25519_public_key,ml_dsa_65_public_key
        FROM trusted_reporter_credential_history WHERE reporter_id=? AND credential_version=?
        """, (REPORTER, version)).fetchone()
    require(row is not None, "reporter credential history is missing")
    begins, expires, ed, pq = row
    require(type(begins) is int and type(expires) is int and 0 < begins < expires
            and isinstance(ed, bytes) and len(ed) == 32 and any(ed)
            and isinstance(pq, bytes) and len(pq) == 1952 and any(pq),
            "unexpected reporter credential data")
    relays = {relay for relay, in db.execute("""
        SELECT relay_id FROM trusted_reporter_credential_relays
        WHERE reporter_id=? AND credential_version=?
        """, (REPORTER, version))}
    return Credential(version, begins, expires, (ed, pq), relays)


def read_receiver(db, role, now):
    state = db.execute("""
        SELECT current_version,revoked_at_ms FROM trusted_reporter_identity_state WHERE reporter_id=?
        """, (REPORTER,)).fetchone()
    require(state is not None and state[1] is None
            and isinstance(state[0], bytes) and len(state[0]) == 8 and any(state[0]),
            f"{role} reporter is missing, revoked, or has an invalid version")
    high = db.execute("""
        SELECT max(credential_version) FROM trusted_reporter_credential_history WHERE reporter_id=?
        """, (REPORTER,)).fetchone()
    require(high == (state[0],), f"{role} reporter has a later issued version")
    current = read_credential(db, state[0])
    require(current.begins <= now and current.relays in EXISTING_SCOPES,
            f"{role} current credential has a future start or unexpected relay scope")
    legacy = {relay for relay, in db.execute("""
        SELECT relay_id FROM health_report_relay_authorization WHERE reporter_id=?
        """, (REPORTER,))}
    require(legacy in EXISTING_SCOPES, f"{role} replay authorization has an unexpected scope")
    epochs = db.execute("""
        SELECT reporting_epoch FROM health_report_epoch_history
        WHERE reporter_id=? AND revoked_at_unix_ms IS NULL
        """, (REPORTER,)).fetchall()
    require(len(epochs) == 1, f"{role} must have exactly one active reporter epoch")
    epoch, = epochs[0]
    sequence = db.execute("""
        SELECT highest_sequence FROM health_report_replay_state
        WHERE reporter_id=? AND reporting_epoch=?
        """, (REPORTER, epoch)).fetchone()
    require(sequence and isinstance(sequence[0], bytes) and len(sequence[0]) == 8,
            f"{role} durable replay cursor is missing")
    return current, epoch, int.from_bytes(sequence[0], "big")


def compatible_history(first, second):
    # The original lab enrollment wrote the same keys and scope with timestamps
    # a fraction of a second apart. Scheduled renewals use one shared window.
    tolerance = 1000 if int.from_bytes(first.version, "big") <= 2 else 0
    return (first.keys == second.keys and first.relays == second.relays
            and abs(first.begins - second.begins) <= tolerance
            and abs(first.expires - second.expires) <= tolerance)


def commit_credential(db, previous, credential):
    db.execute("""
        INSERT INTO trusted_reporter_credential_history
        (reporter_id,credential_version,not_before_ms,not_after_ms,ed25519_public_key,ml_dsa_65_public_key)
        VALUES(?,?,?,?,?,?)
        """, (REPORTER, credential.version, credential.begins, credential.expires, *credential.keys))
    db.executemany("""
        INSERT INTO trusted_reporter_credential_relays (reporter_id,credential_version,relay_id)
        VALUES(?,?,?)
        """, ((REPORTER, credential.version, relay) for relay in sorted(credential.relays)))
    changed = db.execute("""
        UPDATE trusted_reporter_identity_state SET current_version=?
        WHERE reporter_id=? AND current_version=? AND revoked_at_ms IS NULL
        """, (credential.version, REPORTER, previous.version))
    require(changed.rowcount == 1, "active reporter version changed during renewal")


def renew(check):
    with ExitStack() as stack:
        databases = []
        for role in ROLES:
            db = stack.enter_context(closing(connect(STATE / f"{role}-health.db", "ro" if check else "rw")))
            require(db.execute("PRAGMA user_version").fetchone() == (3,), f"{role} health schema is not version 3")
            if not check:
                db.execute("PRAGMA foreign_keys=ON")
                db.execute("PRAGMA synchronous=FULL")
            db.execute("BEGIN" if check else "BEGIN IMMEDIATE")
            databases.append(db)

        now = time.time_ns() // 1_000_000
        receivers = [read_receiver(db, role, now) for db, role in zip(databases, ROLES)]
        (first, epoch, first_cursor), (second, other_epoch, second_cursor) = receivers
        require(first.keys == second.keys and epoch == other_epoch,
                "Policy and Controller have different reporter keys or active epochs")
        with closing(connect(STATE / "reporter-sequence.db", "ro")) as sender:
            counter = sender.execute("""
                SELECT sequence FROM reporter_sequence WHERE reporter=? AND epoch=?
                """, (REPORTER, epoch)).fetchone()
            require(counter and type(counter[0]) is int
                    and 0 < first_cursor <= counter[0] and 0 < second_cursor <= counter[0],
                    "sender sequence is missing or behind an accepted report")

        latest = max(first, second, key=lambda credential: credential.version)
        partial = first.version != second.version
        if partial:
            lagging = min(first, second, key=lambda credential: credential.version)
            advanced_db = databases[0 if first.version > second.version else 1]
            require(compatible_history(lagging, read_credential(advanced_db, lagging.version))
                    and latest.relays == PRIMARY and latest.expires - latest.begins == VALIDITY_MS
                    and latest.begins >= lagging.begins,
                    "reporter versions differ without a compatible renewal history")
        else:
            require(compatible_history(first, second), "reporter credential histories differ")

        due = min(first.expires, second.expires) - now <= RENEW_WITHIN_MS
        if check or not (partial or due or first.relays != PRIMARY or second.relays != PRIMARY):
            expires = datetime.fromtimestamp(min(first.expires, second.expires) / 1000, timezone.utc)
            print(f"REPORTER_RENEWAL_{'CHECK_PASS' if check else 'CURRENT'} "
                  f"expires_utc={expires.isoformat(timespec='seconds')} due={int(due or partial)}")
            return

        if partial and latest.expires - now > RENEW_WITHIN_MS:
            renewed = latest
        else:
            version = int.from_bytes(latest.version, "big") + 1
            require(version < 2**64, "reporter credential version exhausted")
            renewed = Credential(version.to_bytes(8, "big"), now, now + VALIDITY_MS, latest.keys, PRIMARY)
        for db, (previous, _, _) in zip(databases, receivers):
            if previous.version < latest.version < renewed.version:
                # Bring the lagging history up to the compatible latest version
                # in the same transaction before appending the common renewal.
                commit_credential(db, previous, latest)
                previous = latest
            if previous.version != renewed.version:
                commit_credential(db, previous, renewed)

        # SQLite commits each database independently. A later run can finish a
        # partial commit using the two immutable histories and the live keys.
        for db in databases:
            db.commit()
        expires = datetime.fromtimestamp(renewed.expires / 1000, timezone.utc)
        print(f"REPORTER_RENEWAL_PASS generation=3 version={int.from_bytes(renewed.version, 'big')} "
              f"scope=12 expires_utc={expires.isoformat(timespec='seconds')} replay_preserved=1")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="validate enrollment without changing credentials")
    args = parser.parse_args()
    try:
        require(os.geteuid() == 0 and socket.gethostname().split(".")[0] == "aegisroute-server",
                "run this maintenance tool as root on the existing aegisroute-server lab VM")
        getenforce = shutil.which("getenforce", path="/usr/sbin:/usr/bin")
        require(getenforce and subprocess.run([getenforce], capture_output=True, text=True, check=True,
                                             timeout=5).stdout.strip() == "Enforcing",
                "expected SELinux Enforcing")
        control = pwd.getpwnam("aegis-control")
        require(control.pw_uid == control.pw_gid == CONTROL_ID, "unexpected aegis-control identity")
        os.umask(0o077)
        with ExitStack() as stack:
            try:
                for path in LOCKS:
                    take_lock(stack, path, args.check)
            except BlockingIOError:
                require(not args.check, "maintenance or proof window holds a coordination lock")
                print("REPORTER_RENEWAL_DEFERRED reason=coordination_lock")
                return 0
            check_deployment()
            os.setgroups([])
            os.setgid(control.pw_gid)
            os.setuid(control.pw_uid)
            check_deny()
            renew(args.check)
    except (RenewalBlocked, KeyError, OSError, sqlite3.Error, ValueError, subprocess.SubprocessError) as error:
        print(f"REPORTER_RENEWAL_BLOCKED {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
