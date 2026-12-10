"""Provision the local identity and optional native readiness service on Fedora."""

import argparse
import fcntl
import grp
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import sys
import tempfile
import time


ENDPOINTS = {
    "client": ("edge", "10.51.0.10"),
    "destination": ("exit", "10.52.0.10"),
}
STATE_ROOT = Path("/var/lib")
INSTALL_ROOT = Path("/opt/aegisroute")
UNIT_ROOT = Path("/etc/systemd/system")
NOFOLLOW = os.O_NOFOLLOW | os.O_NONBLOCK


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def checked_file(info, uid, mode, length=None, group=None):
    return (
        stat.S_ISREG(info.st_mode)
        and info.st_uid == uid
        and (group is None or info.st_gid == group)
        and stat.S_IMODE(info.st_mode) == mode
        and info.st_nlink == 1
        and (length is None or info.st_size == length)
    )


def trusted_directory(path):
    require(path.is_absolute(), f"Expected an absolute directory: {path}")
    for directory in (*reversed(path.parents), path):
        info = directory.lstat()
        require(
            stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
            f"Unsafe root-managed directory: {directory}",
        )


def read_current(path, limit):
    fd = os.open(path, os.O_RDONLY | NOFOLLOW)
    with os.fdopen(fd, "rb") as source:
        require(checked_file(os.fstat(fd), 0, 0o644), f"Unsafe managed file: {path}")
        return source.read(limit + 1)


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | NOFOLLOW | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(path, data):
    if os.path.lexists(path):
        require(read_current(path, len(data)) == data, f"Existing file differs: {path}")
        return False
    fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=".aegis-")
    try:
        with os.fdopen(fd, "wb") as output:
            os.fchmod(output.fileno(), 0o644)
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.link(temporary, path, follow_symlinks=False)
    finally:
        os.unlink(temporary)
    sync_directory(path.parent)
    return True


def command(*args, check=True):
    return subprocess.run(args, text=True, check=check, capture_output=True, timeout=30)


def role_account(account, home):
    shell = "/usr/sbin/nologin"
    try:
        entry = pwd.getpwnam(account)
    except KeyError:
        command(
            "useradd", "--system", "--user-group", "--home-dir", home,
            "--no-create-home", "--shell", shell, account,
        )
        entry = pwd.getpwnam(account)
    require(
        entry.pw_uid != 0 and pwd.getpwuid(entry.pw_uid).pw_name == account
        and entry.pw_dir == str(home) and entry.pw_shell == shell
        and grp.getgrgid(entry.pw_gid).gr_name == account,
        f"Unexpected service account settings: {account}",
    )
    return entry.pw_uid, entry.pw_gid


def open_private_directory(path, uid, gid):
    fd = os.open(path, os.O_RDONLY | NOFOLLOW | os.O_DIRECTORY)
    info = os.fstat(fd)
    if (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode)) != (uid, gid, 0o700):
        os.close(fd)
        raise RuntimeError(f"Expected service-owned mode 0700 directory: {path}")
    return fd


def public_identity(path, uid, gid):
    directory = open_private_directory(path, uid, gid)
    try:
        private_info = os.stat("identity.private", dir_fd=directory, follow_symlinks=False)
        require(
            checked_file(private_info, uid, 0o600, 4064, gid),
            f"Invalid private identity metadata: {path}",
        )
        fd = os.open("identity.pub", os.O_RDONLY | NOFOLLOW, dir_fd=directory)
        with os.fdopen(fd, "rb") as source:
            require(
                checked_file(os.fstat(fd), uid, 0o600, 1984, gid),
                f"Invalid public identity metadata: {path}",
            )
            data = source.read(1985)
            require(len(data) == 1984, f"Public identity changed during read: {path}")
            return data
    finally:
        os.close(directory)


def check_endpoint_address(address):
    interfaces = json.loads(command("ip", "-j", "-4", "address", "show", "up").stdout)
    matches = [
        interface["ifname"]
        for interface in interfaces
        for info in interface.get("addr_info", [])
        if info.get("local") == address and info.get("prefixlen") == 24
        and info.get("scope") == "global"
    ]
    require(len(matches) == 1, f"Assign {address}/24 to the endpoint's isolated lab interface first")


def active_listener(unit, address):
    for _ in range(32):
        pid = command("systemctl", "show", "--property=MainPID", "--value", unit).stdout.strip()
        listeners = command("ss", "-H", "-ltnp", "sport = :17443").stdout.splitlines()
        if pid.isdecimal() and int(pid) > 0 and any(
            f"{address}:17443" in row.split()[:5] and f"pid={pid}," in row
            for row in listeners
        ):
            return
        time.sleep(0.25)
    raise RuntimeError(f"{unit} did not listen on {address}:17443")


def start_readiness(role, account, address, boundary_role, private_key, pin, binary):
    trusted_directory(UNIT_ROOT)
    profile = pin.with_name("readiness.conf")
    unit = UNIT_ROOT / f"aegisroute-runtime-{role}-readiness.service"
    profile_text = (
        f"version=1\nmode=readiness-only-v1\naccount={account}\nrole={boundary_role}\n"
        f"identity=aegisroute-{role}\ninstance=native-{boundary_role}-v1\n"
        f"private={private_key}\npublic={pin}\nlisten={address}:17443\n"
    )
    unit_text = (
        f"[Unit]\nDescription=AegisRoute {role} native readiness\n"
        "Wants=network-online.target\nAfter=network-online.target\n\n"
        f"[Service]\nType=exec\nUser={account}\nGroup={account}\n"
        f"ExecStart={binary} {profile}\nUMask=0077\nNoNewPrivileges=yes\n"
        "ProtectSystem=strict\nProtectHome=yes\nPrivateTmp=yes\nCapabilityBoundingSet=\n"
        "RestrictAddressFamilies=AF_INET AF_UNIX\n\n[Install]\nWantedBy=multi-user.target\n"
    )
    added_profile = added_unit = started = enabled = False
    try:
        added_profile = publish(profile, profile_text.encode())
        added_unit = publish(unit, unit_text.encode())
        if added_unit:
            command("systemctl", "daemon-reload")
        loaded = command("systemctl", "show", "--property=FragmentPath", "--value", unit.name)
        require(loaded.stdout.strip() == str(unit), f"Unexpected systemd unit fragment for {unit.name}")
        if command("systemctl", "is-active", "--quiet", unit.name, check=False).returncode:
            started = True
            command("systemctl", "start", unit.name)
        active_listener(unit.name, address)
        state = command("systemctl", "is-enabled", unit.name, check=False).stdout.strip()
        require(state in {"enabled", "disabled"}, f"Unexpected enablement for {unit.name}: {state}")
        if state == "disabled":
            enabled = True
            command("systemctl", "enable", unit.name)
    except (KeyboardInterrupt, OSError, RuntimeError, subprocess.SubprocessError) as error:
        rollback = []
        if enabled:
            rollback.append(("disable", unit.name))
        if started:
            rollback.append(("stop", unit.name))
        failures = []
        for args in rollback:
            result = command("systemctl", *args, check=False)
            if result.returncode:
                failures.append(f"systemctl {args[0]}: {result.stderr.strip()}")
        require(not failures, f"Readiness setup failed ({error}), and rollback needs review: {failures}")
        if added_unit:
            unit.unlink()
            command("systemctl", "daemon-reload")
        if added_profile:
            profile.unlink()
        raise
    print(f"ENDPOINT_READINESS_ENABLED role={role} unit={unit.name} listener={address}:17443")


def provision(role: str, installed_bin: Path, *, enable_readiness: bool) -> None:
    """Create local service credentials, export the public pin and optionally start readiness."""
    require(os.geteuid() == 0 and role in ENDPOINTS, "Run endpoint provisioning as root for a valid role")
    boundary_role, address = ENDPOINTS[role]
    account = f"aegis-{role}"
    home = STATE_ROOT / account
    identity = home / "identity"
    role_root = INSTALL_ROOT / role
    installed_bin = Path(installed_bin)
    require(
        installed_bin.is_relative_to(role_root / "releases")
        and installed_bin.parent.parent == role_root / "releases" and installed_bin.name == "bin"
        and installed_bin.resolve(strict=True) == installed_bin,
        "Expected a canonical installed release bin directory",
    )
    trusted_directory(role_root)
    trusted_directory(installed_bin)
    trusted_directory(STATE_ROOT)
    generator = installed_bin / "aegis-native-client-identity"
    boundary = installed_bin / "aegis-native-boundary-service"
    for binary in generator, boundary:
        require(
            checked_file(binary.lstat(), 0, 0o755) and re.fullmatch(r"[A-Za-z0-9_./-]+", str(binary)),
            f"Unsafe installed binary: {binary}",
        )
    if enable_readiness:
        check_endpoint_address(address)
    lock = os.open(role_root / ".endpoint-provision.lock", os.O_CREAT | os.O_RDWR | NOFOLLOW, 0o600)
    try:
        require(checked_file(os.fstat(lock), 0, 0o600), "Unsafe endpoint provisioning lock")
        fcntl.flock(lock, fcntl.LOCK_EX)
        uid, gid = role_account(account, home)
        if not os.path.lexists(home):
            home.mkdir(mode=0o700)
            try:
                os.chown(home, uid, gid)
            except OSError:
                home.rmdir()
                raise
        os.close(open_private_directory(home, uid, gid))
        if not os.path.lexists(identity):
            with tempfile.TemporaryDirectory(dir=STATE_ROOT, prefix=f".{account}-") as staging:
                pending = Path(staging) / "identity"
                pending.mkdir(mode=0o700)
                os.chown(pending, uid, gid)
                os.chmod(staging, 0o711)
                command("runuser", "--user", account, "--", generator, pending)
                public_identity(pending, uid, gid)
                pending.rename(identity)
                sync_directory(home)
        public = public_identity(identity, uid, gid)
        fingerprint = hashlib.sha256(public).hexdigest()
        pin = role_root / f"aegisroute-{role}.pub"
        publish(pin, public)
        publish(pin.with_suffix(".pub.sha256"), f"{fingerprint}  {pin.name}\n".encode())
        print(f"ENDPOINT_PUBLIC_IDENTITY role={role} path={pin} sha256={fingerprint}")
        if enable_readiness:
            start_readiness(role, account, address, boundary_role, identity / "identity.private", pin, boundary)
    finally:
        os.close(lock)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", choices=ENDPOINTS, required=True)
    parser.add_argument("--bin-dir", type=Path, required=True)
    parser.add_argument("--enable-readiness", action="store_true")
    args = parser.parse_args()
    try:
        provision(args.role, args.bin_dir, enable_readiness=args.enable_readiness)
    except KeyboardInterrupt:
        return 130
    except (KeyError, OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        detail = (error.stderr or "").strip() if isinstance(error, subprocess.CalledProcessError) else ""
        if detail:
            print(f"ENDPOINT_PROVISION_FAILED role={args.role} reason={error} ({detail})", file=sys.stderr)
        else:
            print(f"ENDPOINT_PROVISION_FAILED role={args.role} reason={error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
