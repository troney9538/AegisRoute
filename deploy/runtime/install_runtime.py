#!/usr/bin/env python3
"""Build and install the pinned AegisRoute runtime on x86-64 Linux."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile


REVISION = "b1b6626fb62e8b5b958611fff40243878315f7ca"
UPSTREAM = "https://github.com/troney9538/AegisRoute.git"
RELEASE_REF = "refs/heads/milestone/primary-generation-three-in-progress"
PREFIX = Path("/opt/aegisroute")
BUILD_PACKAGES = {
    "dnf": ("cmake", "gcc-c++", "make", "openssl", "openssl-devel", "sqlite-devel", "iproute"),
    "apt-get": ("cmake", "g++", "make", "openssl", "libssl-dev", "libsqlite3-dev", "iproute2"),
}
SERVER_SETUP_BINARIES = {
    "aegis-allocation-db-provision": "persistence",
    "aegis-db-provision": "persistence",
    "aegis-native-client-identity": "controller",
    "aegis-native-path-probe": "router",
}
ENDPOINT = {
    "aegis-native-boundary-service": "router",
    "aegis-native-path-probe": "router",
    "aegis-native-client-identity": "controller",
    "aegis-native-remote-fetch": "controller",
    "aegis-native-http-managed-peer": "controller",
    "aegis-native-sftp-stream-peer": "controller",
}
BINARIES = {
    "server": {
        **SERVER_SETUP_BINARIES,
        "aegis-controller": "controller",
        "aegis-native-issuer-identity": "controller",
        "aegis-native-client-enroll": "controller",
        "aegis-directory": "directory",
        "aegis-sign-inventory": "directory",
        "aegis-policy": "policy",
        "aegis-report-health": "policy",
        "aegis-relay": "relay",
        "aegis-native-stream-router": "router",
        "aegis-native-trust-publish": "trust",
    },
    "client": {**ENDPOINT, "aegis-client": "client"},
    "destination": ENDPOINT,
}
CRYPTO_TESTS = ("aegis-ml-kem-768-test", "aegis-ml-dsa-65-test",
                "aegis-hybrid-key-schedule-test")
ROLE_TEST = {"server": "aegis-native-controller-allocation-test",
             "client": "aegis-native-boundary-delivery-test",
             "destination": "aegis-native-boundary-delivery-test"}


def file_sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def run(*args, capture=False):
    return subprocess.run([str(arg) for arg in args], check=True, text=True,
                          stdout=subprocess.PIPE if capture else None).stdout


def elevate(*args, capture=False):
    return run("sudo", "--", *args, capture=capture)


def check_platform():
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "AMD64"):
        raise ValueError("Run the installer on an x86-64 Linux VM.")
    if sys.version_info < (3, 12):
        raise ValueError("Python 3.12 or later is required. Debian 13 includes a suitable version.")
    os_release = platform.freedesktop_os_release()
    distro = os_release.get("ID", "")
    parents = os_release.get("ID_LIKE", "").split()
    if distro == "fedora":
        package_manager = "dnf"
    elif distro in ("debian", "ubuntu") or "debian" in parents or "ubuntu" in parents:
        package_manager = "apt-get"
    else:
        raise ValueError("Use Fedora, Debian 13, Ubuntu 26.04 LTS, or a compatible Debian-based VM.")
    if os.geteuid() == 0:
        raise ValueError("Run as the VM operator. The installer requests sudo for setup only.")
    if not shutil.which("sudo"):
        raise ValueError("The VM operator needs sudo to install into /opt/aegisroute.")
    return package_manager


def fetch_source(work):
    if not shutil.which("git"):
        raise ValueError("Install Git on the Linux VM or supply --archive and --sha256.")
    checkout = work / "checkout"
    archive = work / "aegisroute-source.tar.gz"
    run("git", "init", "--quiet", "--", checkout)
    run("git", "-C", checkout, "fetch", "--no-tags", "--no-recurse-submodules",
        "--depth=1", UPSTREAM, RELEASE_REF)
    fetched = run("git", "-C", checkout, "rev-parse", "--verify", "FETCH_HEAD^{commit}",
                  capture=True).strip()
    if fetched != REVISION:
        raise ValueError(f"The release reference did not resolve to {REVISION}.")
    run("git", "-C", checkout, "archive", "--format=tar.gz", f"--output={archive}", REVISION)
    digest = file_sha256(archive)
    print(f"AEGISROUTE_SOURCE commit={REVISION} sha256={digest}", flush=True)
    return archive, digest


def expand_source(archive, expected_sha, dest):
    if file_sha256(archive) != expected_sha:
        raise ValueError("The source archive SHA-256 does not match.")
    with tarfile.open(archive, "r:gz") as source:
        if source.pax_headers.get("comment") != REVISION:
            raise ValueError("Expected an archive made from the pinned Generation 3 git commit.")
        members = source.getmembers()
        if any(not member.isfile() and not member.isdir() for member in members):
            raise ValueError("The source archive contains links or special files.")
        source.extractall(dest, members=members, filter="data")
    if not (dest / "CMakeLists.txt").is_file():
        raise ValueError("The source archive must contain the repository at its root.")


def package_installed(package, package_manager):
    if package_manager == "dnf":
        return subprocess.run(
            ["rpm", "-q", "--", package], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        ).returncode == 0
    query = subprocess.run(
        ["dpkg-query", "-W", "-f=${db:Status-Status}", "--", package],
        capture_output=True, text=True,
    )
    return query.returncode == 0 and query.stdout.strip() == "installed"


def prepare_build_tools(role, package_manager):
    packages = BUILD_PACKAGES[package_manager] + (("podman",) if role == "server" else ())
    missing = [package for package in packages if not package_installed(package, package_manager)]
    if missing:
        if package_manager == "apt-get":
            elevate("apt-get", "update")
        elevate(package_manager, "install", "-y", *missing)

    # Detect a stock older Debian or Ubuntu release before starting the build.
    version = run("openssl", "version", capture=True).strip()
    match = re.match(r"OpenSSL (\d+)\.(\d+)\.(\d+)\b", version)
    if not match or tuple(map(int, match.groups())) < (3, 5, 0):
        raise ValueError(f"OpenSSL 3.5 or newer is required for ML-KEM and ML-DSA. Found: {version}")
    algorithms = (
        ("-kem-algorithms", "ML-KEM-768"),
        ("-signature-algorithms", "ML-DSA-65"),
    )
    for category, algorithm in algorithms:
        if algorithm not in run("openssl", "list", category, capture=True).upper():
            raise ValueError(f"The active OpenSSL provider does not list {algorithm}.")


def build_and_test(source, build, role, jobs):
    tests = (*CRYPTO_TESTS, ROLE_TEST[role])
    run("cmake", "-S", source, "-B", build, "-G", "Unix Makefiles",
        "-DCMAKE_BUILD_TYPE=Release", "-DBUILD_TESTING=ON")
    registered = json.loads(run("ctest", "--test-dir", build, "--show-only=json-v1", capture=True))
    if not set(tests).issubset(test["name"] for test in registered["tests"]):
        raise ValueError("The pinned release did not register the required smoke tests.")
    run("cmake", "--build", build, "--parallel", jobs, "--target", *BINARIES[role], *tests)
    run("ctest", "--test-dir", build, "--no-tests=error", "--output-on-failure",
        "-R", "^(" + "|".join(tests) + ")$")
    binaries = {name: build / "cpp" / component / name for name, component in BINARIES[role].items()}
    for name, binary in binaries.items():
        if not binary.is_file() or binary.is_symlink() or not os.access(binary, os.X_OK):
            raise ValueError(f"Expected a built executable: {name}")
    return binaries, tests


def protected(path, *, directory):
    info = path.lstat()
    correct_type = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
    if not correct_type or info.st_uid != 0 or info.st_mode & 0o022:
        raise ValueError(f"Expected a root-owned, non-writable-by-others path: {path}")


def initialize_tree(role):
    for folder in (Path("/opt"), PREFIX, PREFIX / role, PREFIX / role / "releases"):
        if not os.path.lexists(folder):
            elevate("install", "-d", "-m", "0755", "--", folder)
        protected(folder, directory=True)
    return PREFIX / role / "releases"


def read_receipt(release, role):
    protected(release, directory=True)
    protected(release / "bin", directory=True)
    manifest = release / "manifest.json"
    protected(manifest, directory=False)
    receipt = json.loads(manifest.read_text(encoding="utf-8"))
    if receipt.get("source_revision") != REVISION or receipt.get("role") != role:
        raise ValueError(f"Wrong release manifest in {release}.")
    installed = set(receipt["binaries"])
    required = set(BINARIES[role])
    previous_server_layout = role == "server" and installed == required - SERVER_SETUP_BINARIES.keys()
    if installed != required and not previous_server_layout:
        raise ValueError(f"Incomplete or unexpected binary list in {release}.")
    for name, digest in receipt["binaries"].items():
        binary = release / "bin" / name
        protected(binary, directory=False)
        if file_sha256(binary) != digest or not os.access(binary, os.X_OK):
            raise ValueError(f"Installed binary could not be verified: {binary}")
    if role != "server":
        directory = release / "libexec"
        helper = directory / "endpoint_setup.py"
        protected(directory, directory=True)
        protected(helper, directory=False)
        if file_sha256(helper) != receipt.get("endpoint_setup_sha256"):
            raise ValueError(f"Installed enrollment helper could not be verified: {helper}")
    return receipt


def active_release(role, releases):
    link = releases.parent / "current"
    if not os.path.lexists(link):
        return None
    if not link.is_symlink() or link.lstat().st_uid != 0:
        raise ValueError(f"Refusing to use an unexpected current path: {link}")
    release = link.resolve(strict=True)
    if release.parent != releases:
        raise ValueError(f"The current link must refer to a release in {releases}.")
    return release, read_receipt(release, role)


def install_release(role, releases, binaries, tests, archive_sha, work, helper):
    receipt = {
        "source_revision": REVISION,
        "source_archive_sha256": archive_sha,
        "role": role,
        "binaries": {name: file_sha256(path) for name, path in binaries.items()},
        "passed_tests": list(tests),
    }
    if helper is not None:
        receipt["endpoint_setup_sha256"] = file_sha256(helper)
    payload = (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode()
    release = releases / f"{REVISION[:12]}-{hashlib.sha256(payload).hexdigest()[:16]}"
    if not os.path.lexists(release):
        manifest = work / "manifest.json"
        manifest.write_bytes(payload)
        stage = Path(elevate("mktemp", "-d", "--", releases / ".install.XXXXXXXX", capture=True).strip())
        if stage.parent != releases or not stage.name.startswith(".install."):
            raise ValueError(f"Unexpected staging directory: {stage}")
        protected(stage, directory=True)
        elevate("install", "-d", "-m", "0755", "--", stage / "bin")
        for name, binary in binaries.items():
            elevate("install", "-m", "0755", "--", binary, stage / "bin" / name)
        if helper is not None:
            elevate("install", "-d", "-m", "0755", "--", stage / "libexec")
            elevate("install", "-m", "0644", "--", helper, stage / "libexec" / "endpoint_setup.py")
        elevate("install", "-m", "0644", "--", manifest, stage / "manifest.json")
        elevate("chmod", "0755", "--", stage)
        if read_receipt(stage, role) != receipt:
            raise ValueError(f"The installed binaries failed staging verification: {stage}")
        elevate("mv", "--no-clobber", "-T", "--", stage, release)
    if read_receipt(release, role) != receipt:
        raise ValueError(f"An existing release does not match the new build: {release}")
    return release


def select_release(release, releases):
    # Publish the symlink with a rename on the same filesystem.
    temporary = Path(elevate("mktemp", "-d", "--", releases.parent / ".select.XXXXXXXX", capture=True).strip())
    if temporary.parent != releases.parent or not temporary.name.startswith(".select."):
        raise ValueError(f"Unexpected link staging directory: {temporary}")
    protected(temporary, directory=True)
    try:
        elevate("chmod", "0755", "--", temporary)
        elevate("ln", "-s", "--", release, temporary / "link")
        elevate("mv", "-Tf", "--", temporary / "link", releases.parent / "current")
    finally:
        # Only these two installer-owned names are eligible for cleanup.
        if (temporary / "link").is_symlink():
            elevate("rm", "--", temporary / "link")
        elevate("rmdir", "--", temporary)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", choices=BINARIES, required=True)
    parser.add_argument("--config", type=Path,
                        help="root-owned deployment bundle directory for systemd provisioning")
    parser.add_argument("--archive", type=Path,
                        help="local git archive of the pinned release (default: fetch it from GitHub)")
    parser.add_argument("--sha256", help="SHA-256 required with --archive")
    parser.add_argument("--jobs", default=4, type=int)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="verify the installed release without building")
    mode.add_argument("--plan", action="store_true", help="list inputs and targets without setup")
    parser.add_argument("--enable-readiness", action="store_true", help="start the endpoint readiness service")
    args = parser.parse_args()
    if not 1 <= args.jobs <= 64:
        parser.error("--jobs must be between 1 and 64")
    if args.enable_readiness and (args.role == "server" or args.check or args.plan):
        parser.error("--enable-readiness is for a client or destination installation")
    if args.plan:
        print(f"AEGIS_RUNTIME_PLAN role={args.role} revision={REVISION}")
        print("binaries=" + ",".join(BINARIES[args.role]))
        print("tests=" + ",".join((*CRYPTO_TESTS, ROLE_TEST[args.role])))
        return

    if args.config is not None and (args.check or args.enable_readiness):
        parser.error("--config is for installation and supplies its own systemd services")
    package_manager = check_platform()
    provisioner = Path(__file__).resolve().with_name("provision_runtime.py")
    provision = ()
    if args.config is not None:
        if not args.config.is_absolute():
            parser.error("--config requires an absolute path on this VM")
        provision = ("/usr/bin/python3", "-I", provisioner,
                     "--role", args.role, "--config", args.config)
        elevate(*provision, "--validate")
    if args.check:
        releases = PREFIX / args.role / "releases"
        for directory in (Path("/opt"), PREFIX, releases.parent, releases):
            protected(directory, directory=True)
        active = active_release(args.role, releases)
        if active is None:
            raise ValueError(f"No active {args.role} runtime release.")
        print(f"AEGIS_RUNTIME_FILES_VERIFIED role={args.role} release={active[0]}")
        return

    if args.archive is not None or args.sha256 is not None:
        if args.archive is None or not re.fullmatch("[0-9a-fA-F]{64}", args.sha256 or ""):
            parser.error("--archive and a valid --sha256 must be supplied together.")
    helper = Path(__file__).resolve().with_name("endpoint_setup.py") if args.role != "server" else None
    helper_sha = file_sha256(helper) if helper is not None else None
    with tempfile.TemporaryDirectory(prefix="aegis-runtime-build-") as temp:
        work = Path(temp)
        if args.archive is None:
            archive, digest = fetch_source(work)
        else:
            archive, digest = args.archive, args.sha256.lower()
        source = work / "source"
        source.mkdir()
        expand_source(archive, digest, source)
        prepare_build_tools(args.role, package_manager)
        releases = initialize_tree(args.role)
        active = active_release(args.role, releases)
        previous = active[0] if active else None
        if (active and active[1].get("source_archive_sha256") == digest
                and active[1].get("endpoint_setup_sha256") == helper_sha
                and set(active[1]["binaries"]) == set(BINARIES[role])):
            release = active[0]
        else:
            binaries, tests = build_and_test(source, work / "build", args.role, args.jobs)
            release = install_release(args.role, releases, binaries, tests, digest, work, helper)
        if helper is not None:
            options = ("--enable-readiness",) if args.enable_readiness else ()
            elevate("/usr/bin/python3", "-I", release / "libexec" / "endpoint_setup.py",
                    "--role", args.role, "--bin-dir", release / "bin", *options)
        if release != previous:
            select_release(release, releases)
        if provision:
            try:
                elevate("flock", "--exclusive", "/run/aegisroute-install.lock", *provision)
            except (OSError, subprocess.SubprocessError):
                if previous is not None and release != previous:
                    select_release(previous, releases)
                raise
        print(f"AEGIS_RUNTIME_INSTALLED role={args.role} revision={REVISION} release={release}")
        if previous and previous != release:
            print(f"previous_release={previous}")
        if not provision:
            print("Use --config to install the lab network and service bundle for this VM.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, tarfile.TarError, subprocess.CalledProcessError) as exc:
        print(f"AEGIS_RUNTIME_INSTALL_FAILED {exc}", file=sys.stderr)
        sys.exit(1)
