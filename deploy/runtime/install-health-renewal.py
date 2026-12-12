"""Install the optional reporter renewal timer on an existing Gen3 server."""
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import time


SOURCE = Path(__file__).resolve().parent
WORKER = "renew-health-reporter.py"
TIMER = "aegisroute-native-live-health-renewal.timer"
SERVICE = "aegisroute-native-live-health-renewal.service"
UNIT_DIR = Path("/etc/systemd/system")
WORKER_DIR = Path("/usr/local/libexec/aegisroute/native-live-routes-v1")


def command(*args, **kwargs):
    return subprocess.run(args, check=True, timeout=20, **kwargs)


def systemctl(*args):
    return command("/usr/bin/systemctl", *args)


def property_value(unit, name):
    return command(
        "/usr/bin/systemctl", "show", "--property", name, "--value", unit,
        stdout=subprocess.PIPE, text=True,
    ).stdout.strip()


def verify_destination(path):
    # Avoid replacing a symlink or files in a directory writable by a service.
    for directory in path.parents:
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError(f"untrusted installation directory {directory}")
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
            or info.st_nlink != 1 or info.st_mode & 0o022):
        raise RuntimeError(f"untrusted installation file {path}")


def install_file(path, contents):
    if path.exists() and path.read_bytes() == contents and stat.S_IMODE(path.stat().st_mode) == 0o644:
        return False
    descriptor, filename = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    candidate = Path(filename)
    try:
        with os.fdopen(descriptor, "wb") as output:
            os.fchown(output.fileno(), 0, 0)
            os.fchmod(output.fileno(), 0o644)
            output.write(contents)
            output.flush()
            os.fsync(output.fileno())
        os.replace(candidate, path)
    finally:
        candidate.unlink(missing_ok=True)
    return True


def main():
    if len(sys.argv) != 1 or os.geteuid() != 0:
        raise RuntimeError("run this installer as root on the existing Generation 3 server")
    units = (SERVICE, TIMER)
    files = {WORKER_DIR / WORKER: (SOURCE / WORKER).read_bytes()}
    for unit in units:
        files[UNIT_DIR / unit] = (SOURCE / "health-renewal" / unit).read_bytes()
    for path in files:
        verify_destination(path)

    # Check the existing deployment before putting down files or boot links.
    command("/usr/bin/python3", "-I", str(SOURCE / WORKER), "--check")
    refresh = "aegisroute-native-live-health-refresh.timer"
    for name in ("policy", "controller", "health-intake"):
        unit = f"aegisroute-native-live-{name}.service"
        if property_value(unit, "ActiveState") != "active":
            raise RuntimeError(f"{unit} is not active")
    if (property_value(refresh, "ActiveState") != "active"
            or property_value(refresh, "UnitFileState") != "enabled"):
        raise RuntimeError(f"{refresh} must be active and enabled at boot")
    command(
        "/usr/bin/systemd-analyze", "verify",
        *(str(SOURCE / "health-renewal" / unit) for unit in units),
    )

    was_active = (UNIT_DIR / TIMER).exists() and property_value(TIMER, "ActiveState") == "active"
    changed_units = False
    for path, contents in files.items():
        changed = install_file(path, contents)
        changed_units |= changed and path.parent == UNIT_DIR
    if Path("/usr/sbin/restorecon").is_file():
        command("/usr/sbin/restorecon", *(str(path) for path in files))
    systemctl("daemon-reload")
    systemctl("enable", TIMER)
    # Avoid depending on systemctl's directory watcher on the lab server.
    action = "restart" if was_active and changed_units else "start"
    systemctl("--no-block", action, TIMER)
    deadline = time.monotonic() + 12
    while time.monotonic() < deadline:
        if (property_value(TIMER, "ActiveState") == "active"
                and property_value(TIMER, "UnitFileState") == "enabled"):
            print("REPORTER_RENEWAL_TIMER_INSTALLED state=active enabled=1")
            return
        time.sleep(0.25)
    raise RuntimeError("renewal timer did not reach active and enabled; inspect systemctl status")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        raise SystemExit(f"REPORTER_RENEWAL_INSTALL_BLOCKED {error}") from error
