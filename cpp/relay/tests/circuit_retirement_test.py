"""Exercise the relay binary over separate TCP connections (requires cryptography)."""

import hashlib
import hmac
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HEADER = struct.Struct("!4sBBHQQI")
RELAY = b"R14"
CIRCUIT = 1401


def aad(sequence):
    return b"AEGI" + struct.pack("!BQQ", 1, CIRCUIT, sequence) + RELAY


def exchange(port, message_type, sequence, payload):
    header = HEADER.pack(b"AEGI", 1, message_type, 0, CIRCUIT, sequence, len(payload))
    with socket.create_connection(("127.0.0.1", port), timeout=3) as client:
        client.sendall(header + payload)
        client.shutdown(socket.SHUT_WR)
        with client.makefile("rb") as response:
            return response.read()


def establish(port, private):
    public = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    reply = exchange(port, 1, 1, public)
    assert HEADER.unpack(reply[:HEADER.size]) == (b"AEGI", 1, 2, 0, CIRCUIT, 1, 32)
    relay_key = reply[HEADER.size:]
    secret = private.exchange(X25519PublicKey.from_public_bytes(relay_key))
    key = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None,
        info=b"AegisRoute/v1/hop-key" + struct.pack("!Q", CIRCUIT) + RELAY,
    ).derive(secret)
    return relay_key, key


def send_data(port, key, sequence, message):
    nonce = struct.pack("!IQ", 0, sequence)
    encrypted = ChaCha20Poly1305(key).encrypt(nonce, message, aad(sequence))
    ciphertext, tag = encrypted[:-16], encrypted[-16:]
    exchange(port, 3, sequence, nonce + tag + struct.pack("!I", len(ciphertext)) + ciphertext)


def retirement_tag(key, sequence):
    return hmac.digest(key, b"AegisRoute/v1/circuit-destroy" + aad(sequence), hashlib.sha256)


def main():
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]

    with tempfile.TemporaryFile() as log:
        relay = subprocess.Popen(
            ["stdbuf", "-oL", sys.argv[1], str(port), "--relay-id", RELAY.decode()],
            stdout=log, stderr=subprocess.STDOUT,
        )
        try:
            for _ in range(500):
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                        break
                except ConnectionRefusedError:
                    time.sleep(0.02)
            else:
                raise AssertionError(os.pread(log.fileno(), 65536, 0).decode())

            private = X25519PrivateKey.generate()
            first_public, first = establish(port, private)
            send_data(port, first, 2, b"active before retirement")
            exchange(port, 4, 3, bytes(32))
            send_data(port, first, 4, b"active after forged retirement")
            old_tag = retirement_tag(first, 5)
            exchange(port, 4, 5, old_tag)
            send_data(port, first, 6, b"retired traffic")

            # Reuse the peer key and circuit ID to isolate relay-side freshness.
            next_public, replacement = establish(port, private)
            assert next_public != first_public and replacement != first
            exchange(port, 4, 5, old_tag)
            send_data(port, first, 7, b"old key traffic")
            send_data(port, replacement, 7, b"replacement traffic")
            exchange(port, 4, 8, retirement_tag(replacement, 8))
        finally:
            relay.terminate()
            relay.wait(timeout=5)

        log.seek(0)
        output = log.read().decode()
        assert output.count("Circuit 1401 retired") == 2, output
        assert output.count("CIRCUIT_DESTROY rejected") == 2, output
        assert "RELAY_DATA rejected: circuit is not established" in output, output
        assert "RELAY_DATA rejected: AEAD authentication failed" in output, output
        for message in ("active before retirement", "active after forged retirement", "replacement traffic"):
            assert f"Terminal plaintext: {message}" in output, output
        for message in ("retired traffic", "old key traffic"):
            assert f"Terminal plaintext: {message}" not in output, output
        print("PASS: active traffic, authenticated retirement, and fresh replacement")


def test_routes(relay_binary, client_binary):
    from contextlib import ExitStack

    for count in (1, 3, 4):
        with ExitStack() as stack:
            relays = []
            logs = []
            ports = []
            for index in reversed(range(count)):
                if count == 3:
                    port = 7101 + index  # Exercise the unchanged default route.
                else:
                    with socket.socket() as reservation:
                        reservation.bind(("127.0.0.1", 0))
                        port = reservation.getsockname()[1]
                relay_id = f"A{index + 1}"
                args = ["stdbuf", "-oL", relay_binary, str(port), "--relay-id", relay_id]
                if ports:
                    args += ["--next-hop", f"127.0.0.1:{ports[0]}"]
                log = stack.enter_context(tempfile.TemporaryFile())
                relay = subprocess.Popen(args, stdout=log, stderr=subprocess.STDOUT)
                stack.callback(relay.wait, 5)
                stack.callback(relay.terminate)
                relays.insert(0, relay)
                logs.insert(0, log)
                ports.insert(0, port)

            for relay, port in zip(relays, ports):
                for _ in range(500):
                    assert relay.poll() is None, f"relay failed to bind port {port}"
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                            break
                    except ConnectionRefusedError:
                        time.sleep(0.02)
                else:
                    raise AssertionError(f"relay did not start on port {port}")

            command = [client_binary]
            if count != 3:
                command += ["--route", "42"] + [
                    f"A{index},127.0.0.1,{port}" for index, port in enumerate(ports, 1)
                ]
            result = subprocess.run(command, capture_output=True, text=True, timeout=10)
            assert result.returncode == 0, result.stdout + result.stderr
            for _ in range(500):
                # pread leaves the file offset used by the relay untouched.
                output = os.pread(logs[-1].fileno(), 65536, 0).decode()
                if "Terminal plaintext: AEGISROUTE TEST MESSAGE 001" in output:
                    break
                time.sleep(0.02)
            else:
                raise AssertionError(result.stdout + result.stderr + "\n".join(os.pread(log.fileno(), 65536, 0).decode() for log in logs))
            print(f"PASS: {count}-hop client route delivered plaintext")


if __name__ == "__main__":
    main()
    if len(sys.argv) == 3:
        test_routes(sys.argv[1], sys.argv[2])
