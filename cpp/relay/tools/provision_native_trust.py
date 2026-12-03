#!/usr/bin/env python3

import argparse
import os
import sqlite3
import stat
from pathlib import Path

SCHEMA = """
CREATE TABLE native_trust_identity (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    relay_id TEXT NOT NULL,
    instance_id TEXT NOT NULL
);

CREATE TABLE native_trust_sequence (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    sequence BLOB NOT NULL CHECK(
        typeof(sequence) = 'blob'
        AND length(sequence) = 8
        AND sequence != X'0000000000000000'
    )
);
"""

def provision(path, relay, instance):
    if not path.is_absolute():
        raise ValueError("Absolute database path required")

    if ".." in path.parts:
        raise ValueError("Parent traversal rejected")

    for identity in (relay, instance):
        if not identity or len(identity) > 128:
            raise ValueError("Invalid identity")

        if not all(33 <= ord(c) <= 126 for c in identity):
            raise ValueError("Invalid identity characters")

    parent = path.parent
    info = parent.lstat()

    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise PermissionError(
            "Database directory must be owned by "
            "the service identity with mode 0700"
        )

    fd = os.open(
        path,
        os.O_CREAT | os.O_EXCL |
        os.O_NOFOLLOW | os.O_WRONLY,
        0o600
    )
    os.close(fd)

    try:
        with sqlite3.connect(path) as db:
            db.execute("PRAGMA synchronous=FULL")
            db.executescript(SCHEMA)

            db.execute(
                """
                INSERT INTO native_trust_identity
                    (id, relay_id, instance_id)
                VALUES (1, ?, ?)
                """,
                (relay, instance)
            )

            db.commit()

            if db.execute(
                "PRAGMA integrity_check"
            ).fetchone() != ("ok",):
                raise RuntimeError("Integrity check failed")

        print(f"Provisioned: {path}")

    except BaseException:
        path.unlink(missing_ok=True)
        raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser()

    parser.add_argument("--database", required=True, type=Path)
    parser.add_argument("--relay", required=True)
    parser.add_argument("--instance", required=True)

    args = parser.parse_args()

    os.umask(0o077)

    provision(
        args.database,
        args.relay,
        args.instance
    )
