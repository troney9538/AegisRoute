#!/usr/bin/env python3

import contextlib
import socket
import struct
import subprocess
import threading
import time
from pathlib import Path


RELAY = Path("build/cpp/relay/aegis-relay").resolve()

MAGIC = 0x41454749
VERSION = 1
HEARTBEAT = 5

HEADER_FORMAT = "!IBBHQQI"

CELL = struct.pack(
    HEADER_FORMAT,
    MAGIC,
    VERSION,
    HEARTBEAT,
    0,
    0x12345678,
    1,
    0,
)

assert len(CELL) == 28


def make_listener(family):
    listener = socket.socket(family, socket.SOCK_STREAM)

    listener.setsockopt(
        socket.SOL_SOCKET,
        socket.SO_REUSEADDR,
        1,
    )

    host = "::1" if family == socket.AF_INET6 else "127.0.0.1"

    if family == socket.AF_INET6:
        listener.setsockopt(
            socket.IPPROTO_IPV6,
            socket.IPV6_V6ONLY,
            1,
        )

    listener.bind((host, 0))
    listener.listen(1)
    listener.settimeout(5)

    return listener


def run_case(family):
    receiver = make_listener(family)
    relay_reservation = make_listener(socket.AF_INET)

    relay_port = relay_reservation.getsockname()[1]
    receiver_port = receiver.getsockname()[1]

    next_hop = (
        f"[::1]:{receiver_port}"
        if family == socket.AF_INET6
        else f"127.0.0.1:{receiver_port}"
    )

    received = []
    errors = []

    def capture():
        try:
            connection, _ = receiver.accept()

            with connection:
                connection.settimeout(5)

                data = bytearray()

                while len(data) < len(CELL):
                    chunk = connection.recv(
                        len(CELL) - len(data)
                    )

                    if not chunk:
                        break

                    data.extend(chunk)

                received.append(bytes(data))

        except Exception as exc:
            errors.append(str(exc))

    thread = threading.Thread(
        target=capture,
        daemon=True,
    )

    process = None

    try:
        thread.start()

        relay_reservation.close()

        process = subprocess.Popen(
            [
                str(RELAY),
                str(relay_port),
                "--relay-id",
                "DUAL-STACK-TEST",
                "--next-hop",
                next_hop,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )

        deadline = time.monotonic() + 5

        while True:
            if process.poll() is not None:
                raise RuntimeError(
                    "Relay exited before accepting a connection"
                )

            try:
                connection = socket.create_connection(
                    ("127.0.0.1", relay_port),
                    timeout=0.25,
                )
                break

            except OSError:
                if time.monotonic() >= deadline:
                    raise RuntimeError(
                        "Relay listener did not become ready"
                    )

                time.sleep(0.05)

        with connection:
            connection.sendall(CELL)

        thread.join(timeout=6)

        if thread.is_alive():
            raise RuntimeError(
                "Next-hop receiver timed out"
            )

        if errors:
            raise RuntimeError(errors[0])

        if received != [CELL]:
            raise RuntimeError(
                f"Forwarded bytes mismatch: {received!r}"
            )

        print(
            f"PASS: {next_hop} received "
            f"{len(CELL)} identical bytes"
        )

    finally:
        receiver.close()
        relay_reservation.close()

        if process is not None:
            process.terminate()

            try:
                process.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.communicate()

        thread.join(timeout=1)


def main():
    if not RELAY.is_file():
        raise RuntimeError(
            f"Relay executable not found: {RELAY}"
        )

    print("=== IPv4 FORWARDING ===")
    run_case(socket.AF_INET)

    print("=== IPv6 FORWARDING ===")
    run_case(socket.AF_INET6)

    print("PASS: Dual-stack forwarding integration test")


if __name__ == "__main__":
    main()
