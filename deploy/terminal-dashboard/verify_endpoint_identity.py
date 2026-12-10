#!/usr/bin/env python3
"""Run a loopback-only TLS certificate verification fixture."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile


LOOPBACK = "127.0.0.1"
LAB_NAME = "aegis-loopback.invalid"
MISMATCHED_NAME = "wrong-endpoint.invalid"
SOCKET_TIMEOUT = 4
# OpenSSL X509 verification errors exposed by Python's TLS library.
UNTRUSTED_ISSUER = 20
HOSTNAME_MISMATCH = 62


def create_certificates(directory):
    openssl = shutil.which("openssl")
    if openssl is None and sys.platform == "win32":
        program_files = os.environ.get("ProgramW6432") or os.environ.get("ProgramFiles")
        if program_files:
            bundled = Path(program_files) / "Git" / "mingw64" / "bin" / "openssl.exe"
            if bundled.is_file():
                openssl = str(bundled)
    if openssl is None:
        raise RuntimeError("OpenSSL CLI is required on PATH")

    def run(operation, *arguments):
        try:
            subprocess.run([openssl, *arguments], cwd=directory, check=True,
                           capture_output=True, timeout=20)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as error:
            raise RuntimeError(f"OpenSSL {operation} failed") from error

    run("fixture CA creation", "req", "-x509", "-newkey", "rsa:2048", "-sha256",
        "-nodes", "-batch", "-days", "1", "-subj", "/CN=AegisRoute Fixture CA",
        "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", "ca.key", "-out", "ca.pem")
    run("fixture endpoint request", "req", "-new", "-newkey", "rsa:2048", "-sha256",
        "-nodes", "-batch", "-subj", f"/CN={LAB_NAME}", "-keyout", "endpoint.key",
        "-out", "endpoint.csr")
    (directory / "endpoint.ext").write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        f"subjectAltName=DNS:{LAB_NAME}\n",
        encoding="ascii",
    )
    run("fixture endpoint signing", "x509", "-req", "-in", "endpoint.csr",
        "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "1",
        "-sha256", "-extfile", "endpoint.ext", "-out", "endpoint.pem")


def serve_fixture(listener, context):
    outcomes = []
    for expected_success in (True, False, False):
        connection, _ = listener.accept()
        with connection:
            connection.settimeout(SOCKET_TIMEOUT)
            try:
                secured = context.wrap_socket(connection, server_side=True)
            except (ssl.SSLError, ConnectionResetError):
                if expected_success:
                    raise
                # Some Windows TLS peers reset the socket after rejecting the
                # chain. The client still must report the exact X.509 error.
                outcomes.append(False)
                continue
            with secured:
                if secured.recv(1) != b"Q":
                    raise RuntimeError("unexpected loopback fixture request")
                secured.sendall(b"A")
            outcomes.append(True)
    return outcomes


def connect_fixture(port, context, name, expected_error=None):
    with socket.create_connection((LOOPBACK, port), timeout=SOCKET_TIMEOUT) as connection:
        try:
            secured = context.wrap_socket(connection, server_hostname=name)
        except ssl.SSLCertVerificationError as error:
            if expected_error == error.verify_code:
                return
            raise RuntimeError(f"unexpected certificate verification code {error.verify_code}") from error

        with secured:
            if expected_error is not None:
                raise RuntimeError(f"verification unexpectedly accepted case {expected_error}")
            secured.sendall(b"Q")
            if secured.recv(1) != b"A":
                raise RuntimeError("unexpected loopback fixture reply")


def run_fixture(directory):
    create_certificates(directory)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(directory / "endpoint.pem", directory / "endpoint.key")

    trusted = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    trusted.load_verify_locations(cafile=directory / "ca.pem")
    # This context requires certificate verification with an empty trust store.
    untrusted = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((LOOPBACK, 0))
        listener.settimeout(SOCKET_TIMEOUT)
        listener.listen(1)
        port = listener.getsockname()[1]
        with ThreadPoolExecutor(max_workers=1) as worker:
            outcomes = worker.submit(serve_fixture, listener, server)
            connect_fixture(port, trusted, LAB_NAME)
            connect_fixture(port, untrusted, LAB_NAME, UNTRUSTED_ISSUER)
            connect_fixture(port, trusted, MISMATCHED_NAME, HOSTNAME_MISMATCH)
            if outcomes.result(timeout=SOCKET_TIMEOUT) != [True, False, False]:
                raise RuntimeError("loopback server reported unexpected TLS outcomes")


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    try:
        with tempfile.TemporaryDirectory(prefix="aegis-tls-fixture-") as directory:
            run_fixture(Path(directory))
    except (OSError, RuntimeError) as error:
        print(f"ENDPOINT_IDENTITY_CHECK_FAIL reason={error}", file=sys.stderr)
        return 1

    print("ENDPOINT_IDENTITY_TRUSTED_PASS")
    print("ENDPOINT_IDENTITY_UNTRUSTED_CA_REJECTED")
    print("ENDPOINT_IDENTITY_HOSTNAME_REJECTED")
    print("ENDPOINT_IDENTITY_CHECK_PASS scope=loopback_fixture")
    return 0


if __name__ == "__main__":
    sys.exit(main())
