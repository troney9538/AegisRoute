"""Install an operator-prepared AegisRoute systemd deployment bundle."""

import argparse
from contextlib import contextmanager, suppress
import grp
import json
import os
from pathlib import Path, PurePosixPath
import pwd
import re
import stat
import subprocess
import sys

UNIT_ROOT = Path("/etc/systemd/system")
CONFIG_ROOT = Path("/etc/aegisroute")
STATE_ROOT = Path("/var/lib/aegisroute")
QUADLET_ROOT = Path("/etc/containers/systemd")
ACCOUNT = re.compile(r"aegis(?:route)?-[a-z0-9][a-z0-9-]{0,23}")
UNIT = re.compile(r"aegis(?:route|[-.]native)?[-.][a-zA-Z0-9_.-]+\.(service|socket|timer|target)")
QUADLET = re.compile(r"aegis(?:route|[-.]native)?[-.][a-zA-Z0-9_.-]+\.(container|network|volume|image|pod)")
MODE = re.compile(r"0[0-7][0145][0145]")
MAX_FILE = 64 * 1024 * 1024


def require(value, message):
    if not value:
        raise ValueError(message)


def run(*args, check=True, capture=False):
    return subprocess.run(args, check=check, timeout=240, text=True,
                          stdout=subprocess.PIPE if capture else None)


def metadata(path):
    require(path.is_absolute() and ".." not in path.parts, f"Expected a normalized absolute path: {path}")
    for ancestor in reversed(path.parents):
        info = ancestor.lstat()
        require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                f"Unsafe parent directory: {ancestor}")
    return path.lstat()


def source_bytes(path):
    info = metadata(path)
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == 0
            and not info.st_mode & 0o022 and info.st_size <= MAX_FILE, f"Unsafe bundle file: {path}")
    return path.read_bytes()


def contained(path, root):
    return path != root and path.is_relative_to(root)


def unit_names(names, description):
    require(isinstance(names, list) and names and all(isinstance(name, str) and UNIT.fullmatch(name)
                                                      for name in names),
            f"Missing or invalid {description} units")
    require(len(set(names)) == len(names), f"Duplicate {description} unit")
    return tuple(names)


def parse_bundle(root, role):
    data = json.loads(source_bytes(root / "manifest.json"))
    require(data["version"] == 1 and data["role"] == role, "Bundle version or VM role mismatch")
    accounts = {}
    for account in data.get("accounts", []):
        name = account["name"]
        require(ACCOUNT.fullmatch(name) and name not in accounts, f"Invalid or duplicate account: {name}")
        uid = account["uid"]
        require(type(uid) is int and 1 <= uid < 65534 and uid not in accounts.values(),
                f"Invalid or duplicate service UID for {name}")
        accounts[name] = uid
    paths = {}
    for name, entries in (("directories", data.get("directories", [])), ("files", data["files"])):
        for entry in entries:
            target = Path(entry["path"])
            require(target.is_absolute() and ".." not in target.parts and target not in paths,
                    f"Unsafe or duplicate destination: {target}")
            state = contained(target, STATE_ROOT)
            config = contained(target, CONFIG_ROOT)
            standard_unit = target.parent == UNIT_ROOT and UNIT.fullmatch(target.name)
            quadlet = target.parent == QUADLET_ROOT and QUADLET.fullmatch(target.name)
            require(state or config or (name == "files" and (standard_unit or quadlet)),
                    f"Unsupported AegisRoute destination: {target}")
            owner = entry.get("owner", "root")
            group = entry.get("group", owner)
            require(owner in {"root", *accounts} and group in {"root", *accounts},
                    f"Unknown owner or group for {target}")
            mode = entry.get("mode", "0644" if name == "files" else "0755")
            require(MODE.fullmatch(mode), f"Invalid or unsafe mode for {target}")
            if config or standard_unit or quadlet:
                require(owner == "root", f"Root must own configuration in {target}")
            payload = None
            if name == "files":
                relative = PurePosixPath(entry["source"])
                require(not relative.is_absolute() and len(relative.parts) > 1
                        and relative.parts[0] == "payload" and ".." not in relative.parts,
                        f"Bundle file must be below payload/: {entry['source']}")
                payload = source_bytes(root.joinpath(*relative.parts))
            paths[target] = owner, group, int(mode, 8), payload, state

    boot = unit_names(data["enable"], "boot")
    ready = unit_names(data["require_active"], "required active")
    require(all(UNIT_ROOT / name in paths for name in boot), "Each enabled unit must be included as a native unit")
    require(set(boot).issubset(ready), "Enabled units must be included in require_active")
    generated = {f"{path.stem}.service" for path in paths if path.parent == QUADLET_ROOT}
    require(all(UNIT_ROOT / unit in paths or unit in generated for unit in ready),
            "All checked units must be supplied in the bundle")
    return accounts, paths, boot, ready


def get_account(name, uid):
    try:
        user = pwd.getpwnam(name)
    except KeyError:
        require(run("getent", "passwd", str(uid), check=False).returncode == 2,
                f"UID already used by another account: {uid}")
        try:
            group = grp.getgrnam(name)
        except KeyError:
            run("groupadd", "--system", "--gid", str(uid), name)
        else:
            require(group.gr_gid == uid, f"Wrong existing group ID for {name}")
        run("useradd", "--system", "--uid", str(uid), "--gid", str(uid), "--no-create-home",
            "--home-dir", str(STATE_ROOT / name), "--shell", "/usr/sbin/nologin", name)
        user = pwd.getpwnam(name)
    require(user.pw_uid == uid and user.pw_gid == uid and grp.getgrgid(uid).gr_name == name
            and user.pw_shell == "/usr/sbin/nologin", f"Unexpected existing service account: {name}")


@contextmanager
def checked_directory(path, service_ids=()):
    # Hold an open descriptor for each directory lookup so a service cannot
    # redirect a root write by replacing a directory with a symbolic link.
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    descriptor = os.open("/", flags)
    try:
        current = Path("/")
        for name in path.parts[1:]:
            current /= name
            actual = os.open(name, flags, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = actual
            info = os.fstat(descriptor)
            owners = (0, *service_ids) if contained(current, STATE_ROOT) else (0,)
            require(info.st_uid in owners and not info.st_mode & 0o022,
                    f"Unsafe destination parent: {current}")
        yield descriptor
    finally:
        os.close(descriptor)


def check_existing(parent, path, info, entry, uid, gid):
    _, _, mode, payload, state = entry
    expected_type = stat.S_ISDIR if payload is None else stat.S_ISREG
    require(expected_type(info.st_mode) and (info.st_uid, info.st_gid, stat.S_IMODE(info.st_mode))
            == (uid, gid, mode), f"Existing path has unexpected ownership, type, or mode: {path}")
    if payload is not None:
        require(info.st_nlink == 1, f"Refusing multiply linked file: {path}")
        if not state:
            fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=parent)
            with os.fdopen(fd, "rb") as source:
                require(source.read(len(payload) + 1) == payload, f"Existing configuration differs: {path}")


def copy_payload(parent, name, payload, uid, gid, mode):
    # Use a private, randomly named sibling and link without overwriting.
    temporary = ".aegisroute-install-" + os.urandom(12).hex()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    fd = os.open(temporary, flags, 0o600, dir_fd=parent)
    try:
        with os.fdopen(fd, "wb") as output:
            output.write(payload)
            output.flush()
            os.fchown(output.fileno(), uid, gid)
            os.fchmod(output.fileno(), mode)
            os.fsync(output.fileno())
        os.link(temporary, name, src_dir_fd=parent, dst_dir_fd=parent, follow_symlinks=False)
    finally:
        os.unlink(temporary, dir_fd=parent)


def safe_parent(path):
    with checked_directory(path):
        pass


def install_paths(accounts, paths):
    ids = {"root": 0, **accounts}
    for path, entry in sorted(paths.items(), key=lambda item: (len(item[0].parts), str(item[0]))):
        owner, group, mode, payload, _ = entry
        uid, gid = ids[owner], ids[group]
        with checked_directory(path.parent, accounts.values()) as parent:
            try:
                info = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
            except FileNotFoundError:
                if payload is None:
                    os.mkdir(path.name, mode=0o700, dir_fd=parent)
                    fd = os.open(path.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                    try:
                        os.fchown(fd, uid, gid)
                        os.fchmod(fd, mode)
                    finally:
                        os.close(fd)
                else:
                    copy_payload(parent, path.name, payload, uid, gid, mode)
            else:
                check_existing(parent, path, info, entry, uid, gid)


def active(unit):
    return run("systemctl", "is-active", "--quiet", unit, check=False).returncode == 0


def enable_services(boot, ready):
    previous_active = {unit for unit in ready if active(unit)}
    new_links = []
    try:
        for unit in boot:
            if run("systemctl", "is-enabled", "--quiet", unit, check=False).returncode != 0:
                new_links.append(unit)
                run("systemctl", "enable", unit)
        for unit in boot:
            enabled = run("systemctl", "is-enabled", unit, check=False, capture=True)
            require(enabled.stdout.strip() == "enabled", f"No persistent systemd boot link for {unit}")
        run("systemctl", "start", *boot)
        failed = [unit for unit in ready if not active(unit)]
        require(not failed, "Required units did not reach active state: " + ", ".join(failed))
    except (ValueError, OSError, subprocess.SubprocessError):
        for unit in reversed(ready):
            if unit not in previous_active:
                with suppress(OSError, subprocess.SubprocessError):
                    run("systemctl", "stop", unit, check=False)
        for unit in reversed(new_links):
            with suppress(OSError, subprocess.SubprocessError):
                run("systemctl", "disable", unit, check=False)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--role", choices=("server", "client", "destination"), required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--validate", action="store_true", help="check the bundle without changing the VM")
    args = parser.parse_args()
    require(os.geteuid() == 0, "Bundle verification and deployment require sudo")
    require(Path("/run/systemd/system").is_dir(), "Boot the target Linux system with systemd")
    accounts, paths, boot, ready = parse_bundle(args.config, args.role)
    print(f"AEGIS_BUNDLE_VALID role={args.role} files_and_directories={len(paths)}", flush=True)
    if args.validate:
        return
    for name, uid in accounts.items():
        get_account(name, uid)
    for root in (CONFIG_ROOT, STATE_ROOT):
        if not os.path.lexists(root):
            safe_parent(root.parent)
            root.mkdir(mode=0o755)
        safe_parent(root)
    if any(path.parent == QUADLET_ROOT for path in paths) and not os.path.lexists(QUADLET_ROOT):
        safe_parent(QUADLET_ROOT.parent)
        QUADLET_ROOT.mkdir(mode=0o755)
    install_paths(accounts, paths)
    if Path("/sys/fs/selinux/enforce").exists():
        restore = [str(path) for path in paths]
        if restore:
            run("restorecon", "--", *restore)
    native_units = [str(path) for path in paths if path.parent == UNIT_ROOT]
    run("systemctl", "daemon-reload")
    run("systemd-analyze", "verify", *native_units)
    enable_services(boot, ready)
    print(f"AEGIS_SYSTEM_READY role={args.role} active={len(ready)} boot_units={len(boot)}")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as exc:
        print(f"AEGIS_SYSTEM_INSTALL_FAILED {exc}", file=sys.stderr)
        sys.exit(1)
