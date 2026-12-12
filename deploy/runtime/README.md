# Install AegisRoute runtime and services

Install one role per x86-64 Linux system. Use Fedora 45, Debian 13, or Ubuntu
26.04 as the starting point. The installer needs Python 3.12 or later, Git
for online source retrieval, systemd for service setup, and a non-root
account with sudo access. It uses `dnf` on Fedora and `apt-get` on Debian
and Ubuntu. Dependencies must provide OpenSSL 3.5 or newer with working
ML-KEM-768 and ML-DSA-65 support. Stock Debian 12 and Ubuntu 24.04 packages
do not meet that OpenSSL requirement.

## Install from Fedora, Debian, or Ubuntu

On the target machine, clone the repository and run the corresponding role.
The example installs the server from its deployment bundle.

```bash
git clone https://github.com/troney9538/AegisRoute.git
cd AegisRoute
bash deploy/runtime/install-aegisroute.sh --role server --config /etc/aegisroute-bundles/server
```

Use `--role client` and `/etc/aegisroute-bundles/client` on the client. Use
`--role destination` and `/etc/aegisroute-bundles/destination` on the destination.
Use `--jobs 4` to set build parallelism or `--plan` to list the pinned source,
binaries, and tests without setup. A machine without GitHub access can use
`--archive PATH --sha256 DIGEST` with a `git archive --format=tar.gz` made
from the [pinned commit](https://github.com/troney9538/AegisRoute/commit/b1b6626fb62e8b5b958611fff40243878315f7ca).
The package manager still needs its repositories when dependencies are missing.

## Install from Windows PowerShell

Use Git, OpenSSH, and a Linux target for each role. Configure VM SSH key
authentication, confirm the Linux VM's SSH host key through its console, and
verify strict batch SSH from Windows before installing. Set the Linux paths
to the corresponding root-owned bundles on each VM. Windows transfers the
pinned source archive and installer scripts, with their SHA-256 checksums.
The bundles stay on the Linux VMs.

```powershell
& './deploy/runtime/Install-AegisRouteOnVm.ps1' -Target 'operator@server-vm' -Role server -Config '/etc/aegisroute-bundles/server'
& './deploy/runtime/Install-AegisRouteOnVm.ps1' -Target 'operator@client-vm' -Role client -Config '/etc/aegisroute-bundles/client'
& './deploy/runtime/Install-AegisRouteOnVm.ps1' -Target 'operator@destination-vm' -Role destination -Config '/etc/aegisroute-bundles/destination'
```

Use `-Jobs 4` to set build parallelism. Deployment uses the same Linux
installer and service checks as the Bash workflow.

## Build-only and enrollment steps

1. On each machine install without `--config` or `-Config` to get role binaries
   before preparing the bundle. The binaries are installed under
   `/opt/aegisroute/<role>/current/bin` after their CTest smoke tests pass.
2. The client and destination installers generate or reuse their local
   identities. Record the `ENDPOINT_PUBLIC_IDENTITY` path and fingerprint and
   exchange only the public pins for enrollment. The private identities stay
   on their respective machines.
3. Set up the data links expected by the pinned native services. The validated
   client link uses server `10.51.0.1/24` and client `10.51.0.10/24`. The
   destination link uses server `10.52.0.1/24` and destination
   `10.52.0.10/24`. Preserve the interface names expected by the peer configs
   or update and verify the runtime's bindings before enabling the units.
4. Prepare the role bundles with fresh host and relay keys, enrolled endpoint
   pins, and the service inputs below. Repeat installation with the bundle path
   to copy configurations and state, create systemd boot links, and start the
   required services.

To check endpoint readiness before installing an endpoint's services, use
`--enable-readiness` in Bash or `-EnableReadiness` in PowerShell during its
build-only install. This starts a separate listener. Stop and disable that
readiness unit before enabling a deployment service on the same address and
port. Readiness proves the listener and local identity, while endpoint
enrollment and a protected transaction require the complete deployment.

## Deployment bundle

A bundle describes one Linux machine. Place `manifest.json` and a `payload/`
directory in a root-owned directory such as `/etc/aegisroute-bundles/server`.
The bundle, its files, and all parent directories must be owned by root and
protected against group or other writes. Use regular files. Include only
reviewed service definitions because systemd will run their commands.

```json
{
  "version": 1,
  "role": "server",
  "accounts": [{"name": "aegis-control", "uid": 10001}],
  "directories": [
    {"path": "/etc/aegisroute/server", "mode": "0750", "group": "aegis-control"},
    {"path": "/var/lib/aegisroute/server", "mode": "0700", "owner": "aegis-control"}
  ],
  "files": [
    {"source": "payload/controller.env", "path": "/etc/aegisroute/server/controller.env", "mode": "0640", "group": "aegis-control"},
    {"source": "payload/aegisroute-server.target", "path": "/etc/systemd/system/aegisroute-server.target"},
    {"source": "payload/aegisroute-controller.service", "path": "/etc/systemd/system/aegisroute-controller.service"}
  ],
  "enable": ["aegisroute-server.target"],
  "require_active": ["aegisroute-server.target", "aegisroute-controller.service"]
}
```

This example illustrates the manifest shape. A working server bundle must
also supply its Directory, Policy, health reporting, Trust publisher, relay
and router services, private Podman networks and addresses, initialized
security databases, and fresh signed inventory and authorization. Seed the
application authority in its default DENY state. Supply relay and router
topology and pinned images for the deployment. The bundle installer supports
native systemd units under `/etc/systemd/system` and Podman Quadlets under
`/etc/containers/systemd` for the configured networks and containers.
Quadlet-created services can be dependencies of a native target.

For each endpoint, include its matching service configuration, server and
relay pins, application service dependencies, and the systemd units for its
role. Use the locally generated endpoint identity and match it to the public
identity enrolled on the server. Private keys and initialized state are
deployment inputs and should remain outside Git.

- Use service names beginning with `aegisroute-` or `aegis-native-`.
  Include installable boot units in `enable` and long-running units, timers,
  targets, or retained verification oneshots in `require_active`.
- Set service binary paths under `/opt/aegisroute/<role>/current/bin`.
  Keep unit and configuration files root-owned. Declare nested directories
  needed under `/etc/aegisroute` and `/var/lib/aegisroute`.
- The manifest can assign a declared service account to a state directory
  or seed file. Its group gets the same number as its UID. For example,
  Controller and Policy account compatibility requires UID/GID 10001.
- Files under `/var/lib/aegisroute` seed missing state. Re-running the
  installer preserves existing state with matching ownership and permissions.
  Configuration files must match an existing file at the same path. Plan
  configuration migrations separately.
- Check service dependencies and configure readiness in the supplied units.
  A required systemd service reaching `active` verifies the installer
  receipt. Verify signed inventory, health, and protected traffic separately.

## Verify installation

The build prints `AEGIS_RUNTIME_INSTALLED`. A service bundle install first
prints `AEGIS_SYSTEM_READY` only after its required units reach active.
Check the binary receipt on each machine:

```bash
bash deploy/runtime/install-aegisroute.sh --role server --check
```

Check the role units with `systemctl status` and inspect failures with
`journalctl -b -u UNIT`. A failed activation attempts to stop newly started
required units and remove boot links created by that attempt. It retains
the built release and staged configuration for diagnosis or retry.

For the existing laboratory's operation and evidence, see the
[terminal dashboard guide](../terminal-dashboard/README.md). A clean
Generation 3 lab with a freshly generated bundle has not yet been verified.

## Keep Generation 3 health reporting active

On the prepared Fedora `aegisroute-server` VM, the native health-refresh timer
continues to submit signed observations as the system runs. A separate,
opt-in timer checks the reporter credential every 15 minutes and after boot.
When a credential has 12 hours or less remaining, the worker issues a new
24-hour version for the 12 primary relays. The same reporter identity,
signing keys, epoch, and durable replay counters stay in use. Policy and the
Controller keep enforcing credential expiry and recent signed health.

From a trusted checkout on the existing server VM, install the maintenance
timer as an administrator.

```bash
sudo /usr/bin/python3 -I deploy/runtime/install-health-renewal.py
```

The installer checks the existing native services, Generation 3 enrollment,
and primary-only configuration. It expects all four application roles at
DENY. Schedule installation outside an HTTP or SFTP proof window. Once
installed, a busy maintenance or proof lock defers renewal to a later timer
run. Renewing can also recover an expired credential after downtime, provided
the enrolled reporter remains unrevoked in both stores.

Inspect the timer and its most recent checks.

```bash
systemctl list-timers aegisroute-native-live-health-renewal.timer
sudo journalctl -b -u aegisroute-native-live-health-renewal.service --no-pager
sudo /usr/bin/python3 -I /usr/local/libexec/aegisroute/native-live-routes-v1/renew-health-reporter.py --check
```

`REPORTER_RENEWAL_TIMER_INSTALLED` confirms scheduling. A renewal reports
`REPORTER_RENEWAL_PASS` after both credential stores are updated. Verify
accepted fresh reports and route eligibility in the Controller, then run the
protected HTTP proof and check that all four roles return to DENY. Verify
renewal across an expiration boundary and after a VM reboot before relying on
unattended operation.

To stop scheduled renewal, disable the maintenance timer. Existing
credentials continue to expire at their recorded deadlines.

```bash
sudo systemctl disable --now aegisroute-native-live-health-renewal.timer
```

See the [December 12 lab record](../../docs/research/health-reporter-recovery.md)
for the expiry and recovery observed during manual testing.
