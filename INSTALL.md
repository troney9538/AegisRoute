# Install AegisRoute

AegisRoute uses three Linux machines. The server runs the control plane and
relay mesh. The client starts the protected transfer. The destination runs
the receiving application. You can run the installer locally in Bash or
control the Linux targets from Windows PowerShell over SSH.

## Minimum VM allocations

Use these as planning minimums for a small lab with in-VM compilation at two
parallel jobs. These are recommended starting allocations. The project has
not measured the lowest usable VM sizes or verified a clean deployment on
every listed distribution.

| VM role | vCPU | RAM | Virtual disk | Network adapters |
| --- | ---: | ---: | ---: | --- |
| Server | 4 | 8 GiB | 60 GiB | 3, one management and two separate lab adapters |
| Client | 2 | 4 GiB | 32 GiB | 2, one management and one client-side lab adapter |
| Destination | 2 | 4 GiB | 32 GiB | 2, one management and one destination-side lab adapter |

Reserve at least 16 GiB of guest RAM plus memory for the host. Allow extra
disk for package caches, compiled releases, Podman images, database state,
and logs. Use a separate update adapter if the management network cannot
reach package repositories.

All three VMs need an x86-64 Linux guest, Python 3.12 or newer, systemd, and a
non-root operator with sudo access. Start with Fedora 45, Debian 13, or Ubuntu
26.04. The installer requires OpenSSL 3.5 or newer with working ML-KEM-768 and
ML-DSA-65 support. Stock Debian 12 and Ubuntu 24.04 packages lack that
OpenSSL version.

## Dependencies

### Install before running the installer

- **Every Linux VM** needs Bash, Python 3.12 or newer as `python3`, GNU
  coreutils (including `sha256sum` and `base64`), and a non-root operator
  with `sudo` access. Make the distribution's package repositories
  reachable from each VM.
- **Local Bash builds** need Git on the Linux VM to fetch the pinned
  source. For an offline build, see the [runtime guide](deploy/runtime/README.md)
  for the archive and SHA-256 options.
- **Windows-operated builds** need PowerShell, Git, and the OpenSSH
  client tools `ssh` and `scp` on Windows. Install and start the OpenSSH
  server (`openssh-server`) on each Linux target. Use an operator SSH key
  and verify each VM's host key before running the installer.
- **Service activation** needs a running systemd, `flock` from
  `util-linux`, and the standard Linux account tools (`useradd` and
  `groupadd`). SELinux-enabled targets also need `restorecon` from
  `policycoreutils` to label the installed files.

### Packages the installer adds when missing

| Purpose | Fedora (`dnf`) | Debian or Ubuntu (`apt-get`) |
| --- | --- | --- |
| Build and run smoke tests | `cmake`, `gcc-c++`, `make` | `cmake`, `g++`, `make` |
| OpenSSL tools and headers | `openssl`, `openssl-devel` | `openssl`, `libssl-dev` |
| SQLite headers | `sqlite-devel` | `libsqlite3-dev` |
| Network inspection tools | `iproute` | `iproute2` |
| Server containers and private networks | `podman` (server only) | `podman` (server only) |

The source needs CMake 3.25 or newer, including CTest, and a compiler
that supports C++23. The installer checks that OpenSSL is 3.5 or newer
and can use ML-KEM-768 and ML-DSA-65 before compiling.

### Dependencies for the prepared lab

The role bundles supply the service configuration, identities and trust
inputs described in [step 3](#3-prepare-the-deployment-bundles). Install
the destination application required by the workload, such as its SSH/SFTP
service or HTTP application. For the optional dashboard and live proof
runners, use their [separate setup instructions](deploy/terminal-dashboard/README.md).

## 1. Connect the VM networks

Put the client data adapter and server client-side data adapter on one
isolated switch or bridge. Put the destination data adapter and server
destination-side data adapter on a different isolated switch or bridge.
Keep SSH on the management network. The pinned runtime and lab profiles
use these data addresses.

| Isolated link | Server address | Endpoint address |
| --- | --- | --- |
| Client side | `10.51.0.1/24` | Client `10.51.0.10/24` |
| Destination side | `10.52.0.1/24` | Destination `10.52.0.10/24` |

Confirm address and interface assignments with `ip -br address` on each VM.
Use the Linux interface names expected by the peer configurations. The
hostnames in the PowerShell examples refer to your management addresses.

## 2. Build each role and record endpoint public keys

For a fresh deployment, run this step first to compile and create endpoint
identities. If all three machines already have the matching runtime and
identities, proceed to the deployment bundle step.

### Windows PowerShell

Clone the repository. Verify the SSH host keys through each VM's console and
confirm key-based login to all three management addresses. From the repository
root, replace the example account and hostnames with yours.

```powershell
git clone https://github.com/troney9538/AegisRoute.git
Set-Location AegisRoute
ssh -o BatchMode=yes -o StrictHostKeyChecking=yes operator@server-vm true
& './deploy/runtime/Install-AegisRouteOnVm.ps1' -Target 'operator@server-vm' -Role server -Jobs 2
& './deploy/runtime/Install-AegisRouteOnVm.ps1' -Target 'operator@client-vm' -Role client -Jobs 2
& './deploy/runtime/Install-AegisRouteOnVm.ps1' -Target 'operator@destination-vm' -Role destination -Jobs 2
```

### Fedora, Debian, or Ubuntu Bash

Install Git on each Linux target if needed. On Fedora, run
`sudo dnf install -y git`. On Debian or Ubuntu, run `sudo apt-get update`
followed by `sudo apt-get install -y git`. Clone the repository on each
target, then run the server command on the server. Substitute `client` or
`destination` on the other two VMs.

```bash
git clone https://github.com/troney9538/AegisRoute.git
cd AegisRoute
bash deploy/runtime/install-aegisroute.sh --role server --jobs 2
```

A successful run prints `AEGIS_RUNTIME_INSTALLED`. Save the
`ENDPOINT_PUBLIC_IDENTITY` paths and fingerprints from the client and
destination. Exchange only the public keys for enrollment. Keep the private
keys on the machines that generated them.

## 3. Prepare the deployment bundles

The installer applies a prepared bundle for each role. Use the
[deployment bundle format](deploy/runtime/README.md#deployment-bundle)
to assemble the server's mesh and service definitions, signed inventory,
trust state, and public endpoint enrollments. Prepare the corresponding
endpoint services and pinned trust files on the client and destination.
Seed the application authorization in the default DENY state.

Put the role's `manifest.json` and `payload/` directory under
`/etc/aegisroute-bundles/<role>` on that VM. The directory, its parent
directories, and the files must be root-owned and protected against writes
by other users. A generated, ready-to-activate bundle for a new lab is
still required. The repository includes a manifest example and does not
automatically generate the full topology or trust state.

You can check the bundle before activation from a Linux checkout. Replace
both occurrences of `server` with the target role as needed.

```bash
sudo /usr/bin/python3 -I deploy/runtime/provision_runtime.py --role server --config /etc/aegisroute-bundles/server --validate
```

`AEGIS_BUNDLE_VALID` confirms the bundle structure and permissions. Service
behavior is checked during and after activation.

## 4. Activate the server, then the endpoints

Re-run the installer for the server with its bundle. Run the configured client
and destination installs after the server services are active. The installer
installs the bundle files, selects the release through the `current` symlink,
and creates the systemd boot links for the declared units.

**Windows PowerShell**

```powershell
& './deploy/runtime/Install-AegisRouteOnVm.ps1' -Target 'operator@server-vm' -Role server -Jobs 2 -Config '/etc/aegisroute-bundles/server'
& './deploy/runtime/Install-AegisRouteOnVm.ps1' -Target 'operator@client-vm' -Role client -Jobs 2 -Config '/etc/aegisroute-bundles/client'
& './deploy/runtime/Install-AegisRouteOnVm.ps1' -Target 'operator@destination-vm' -Role destination -Jobs 2 -Config '/etc/aegisroute-bundles/destination'
```

**Linux Bash**

On the server, run this from the repository root. On the client and destination,
replace both role values with the role of that machine.

```bash
bash deploy/runtime/install-aegisroute.sh --role server --jobs 2 --config /etc/aegisroute-bundles/server
```

## 5. Verify the installation

1. Confirm the configured install printed `AEGIS_SYSTEM_READY` and
   `AEGIS_RUNTIME_INSTALLED` for each role.
2. Run `bash deploy/runtime/install-aegisroute.sh --role server --check`
   on the server, with the appropriate role on each endpoint. Look for
   `AEGIS_RUNTIME_FILES_VERIFIED`. To inspect the server's selected release,
   run `readlink -f /opt/aegisroute/server/current`.
3. Check each manifest boot unit with `systemctl is-enabled UNIT` and each
   required service with `systemctl is-active UNIT`. Use the actual unit
   name in place of `UNIT`. For startup failures use `journalctl -b -u UNIT`.
4. Verify the signed inventory and relay health on the server. Then run a
   protected HTTP or SFTP test with the two endpoints and check both
   receipts. Use the [dashboard and proof guide](deploy/terminal-dashboard/README.md)
   after the lab is provisioned. A service being active does not prove a
   protected application transfer.

See the [runtime guide](deploy/runtime/README.md) for offline builds, the
bundle manifest, and endpoint readiness.
