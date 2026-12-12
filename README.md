# AegisRoute

# This repository uses MIT License.

See the [MIT license text](LICENSE).

AegisRoute is an experimental secure-communications platform inspired by
onion routing. The three-VM Hyper-V lab carries protected SFTP and HTTP
between a client and a destination. The server runs the control plane and
primary relay mesh. The client and server dashboards show the selected
circuits, transfer receipts, and authorization state.

## Verified in the lab

The [December 10, 2026 Generation 3 proof](https://github.com/troney9538/AegisRoute/commit/b1b6626fb62e8b5b958611fff40243878315f7ca)
used 12 relays across primary domains A–D. The protected HTTP and SFTP
runs used three outbound hops and a separately allocated four-hop return
circuit. Both endpoints cleaned up after each proof, and the server restored
all four authorization roles to DENY.

| Check | Observed result |
| --- | --- |
| Ordinary SFTP | The client uploaded and downloaded a 4 MiB file over the ordinary lab entry and exit. Both copies matched the expected SHA-256 digest. See the [VPN OFF baseline](https://github.com/troney9538/AegisRoute/blob/b1b6626fb62e8b5b958611fff40243878315f7ca/docs/research/sftp-off-bb2d8cec6a0f.md). |
| Protected IPv4 SFTP | The same 4 MiB file made a protected round trip, both copies matched the digest, and the destination SSH journal recorded the application-facing source. |
| Protected HTTP | The client verified the 2,240-byte response body by SHA-256. The destination journal recorded `127.0.0.1` as the HTTP application peer. |
| Authenticated IPv6 relay transport | The deployed mesh carried fresh authenticated relay responses from C1 to D1 and from D1 to C1. |

The [December 12 follow-up](docs/research/health-reporter-recovery.md) records
the reporter credential expiry, the failed HTTP attempt, and the successful
repeat after manual renewal. The optional [reporter renewal timer](deploy/runtime/README.md#keep-generation-3-health-reporting-active)
is available for the prepared Generation 3 server.

## How the live service works

1. The Controller uses the authenticated relay inventory and signed health
   observations to build candidates. It requires distinct domains within a
   circuit, prefers routes with fewer degraded relays and less overlap with
   existing allocations, and breaks ties among equally ranked candidates.
   Policy must approve the selection before the Controller issues credentials.
2. The Controller plan identifies the relay order, inventory generation,
   per-hop circuit IDs, and signed authorizations. Each direction gets an
   independent allocation. A retry can retain its existing allocation.
3. The sending endpoint establishes keys directly with each selected relay.
   X25519 and ML-KEM-768 supply two shared secrets. HKDF-SHA-256 binds the
   traffic keys to the handshake transcript. Relay authentication uses Ed25519
   and ML-DSA-65 signatures, and the peers confirm the keys before use.
   ChaCha20-Poly1305 protects the onion layers. The handshake's secure
   buffers wipe temporary key material when it leaves scope. The endpoint
   clears its hop keys when it retires the circuit.
4. The destination boundary delivers the protected traffic to its local
   application. The proof runners confirm the result, retire their temporary
   workers, and close the authorization window.

The routers carry streams between isolated lab networks. The relays implement
protocol and cryptographic processing. The IPv6 evidence covers the tested
relay transport. The application evidence covers the named IPv4 SFTP and HTTP
runs.

The health refresh timer submits signed relay observations throughout server
operation. Policy and the Controller check the reporter credential's validity,
and routes require recent accepted observations. Credential renewal is a
separate maintenance task.

## Install AegisRoute

Follow the [step-by-step installation guide](INSTALL.md) for minimum VM
allocations, network setup, first builds, and service verification. On fresh
VMs, build each role and record the endpoint public keys before preparing
deployment bundles.

The runtime runs on Linux with systemd. Use an x86-64 Fedora 45, Debian 13,
or Ubuntu 26.04 VM or Linux machine with Python 3.12 or later and a sudo-capable
non-root account. The installer uses the distribution's package manager and
checks for OpenSSL 3.5 or newer with ML-KEM-768 and ML-DSA-65 available.
On a Windows workstation, use PowerShell to install onto the Linux VMs over SSH.

1. Prepare the server, client, and destination Linux systems. Assign the
   isolated data interfaces for your deployment. Keep management SSH available
   independently of the test links.
2. Put each role's root-owned bundle on the corresponding Linux system under
   `/etc/aegisroute-bundles/ROLE`. The
   [deployment bundle guide](deploy/runtime/README.md#deployment-bundle)
   lists the required mesh, identity, state, and service inputs. Bundles are
   deployment-specific. This repository does not ship a generated Generation 3
   bundle for a new lab.
3. Run the installer once per role using one of the commands below. It builds the
   pinned source, runs CTest smoke checks, creates the runtime's `current` symlink,
   installs the supplied files and units, and enables and verifies the configured
   systemd services. A successful service activation prints `AEGIS_SYSTEM_READY`;
   verify protected application traffic separately after all three roles are up.

### Windows workstation

Install Git and the OpenSSH client, clone the repository, and confirm you can
connect to each VM with your SSH key and a verified host key. From the repository
root in PowerShell, substitute the actual VM hostnames and account.

```powershell
& './deploy/runtime/Install-AegisRouteOnVm.ps1' -Target 'operator@server-vm' -Role server -Config '/etc/aegisroute-bundles/server'
& './deploy/runtime/Install-AegisRouteOnVm.ps1' -Target 'operator@client-vm' -Role client -Config '/etc/aegisroute-bundles/client'
& './deploy/runtime/Install-AegisRouteOnVm.ps1' -Target 'operator@destination-vm' -Role destination -Config '/etc/aegisroute-bundles/destination'
```

### Fedora or Debian-based system

On each target Linux system, install Git if needed. Use the appropriate package
manager for that system.

```bash
# Fedora
sudo dnf install -y git

# Debian or Ubuntu
sudo apt-get update
sudo apt-get install -y git
```

On the Linux server, clone the repository and run the server installer.

```bash
git clone https://github.com/troney9538/AegisRoute.git
cd AegisRoute
bash deploy/runtime/install-aegisroute.sh --role server --config /etc/aegisroute-bundles/server
```

On the client and destination, clone the repository and replace both
server role values with the matching role for that machine.

Omit `--config` or `-Config` to build and install role binaries before preparing
the deployment bundle. See the [installer guide](deploy/runtime/README.md) for
verification, offline installation, and configuration details.

## Dashboard installation on prepared lab VMs

These Windows PowerShell entry points check the prepared Generation 3 lab and
install each role's dashboard tools into the operator account. The VMs need
their assigned lab interfaces, existing trusted SSH access, and deployed
Generation 3 service configuration.

| VM | Installation entry point | Existing runtime checked |
| --- | --- | --- |
| Server | [Install-AegisRouteServer.ps1](deploy/Install-AegisRouteServer.ps1) | Control plane and primary relay mesh |
| Client | [Install-AegisRouteClient.ps1](deploy/Install-AegisRouteClient.ps1) | Operator dashboard and protected client peer |
| Destination | [Install-AegisRouteDestination.ps1](deploy/Install-AegisRouteDestination.ps1) | Destination boundary, SFTP, and loopback HTTP |

From the repository root, check the three roles first:

```powershell
& './deploy/Install-AegisRouteServer.ps1' -PreflightOnly
& './deploy/Install-AegisRouteClient.ps1' -PreflightOnly
& './deploy/Install-AegisRouteDestination.ps1' -PreflightOnly
```

Run the same scripts without `-PreflightOnly` to install the dashboard tools.
See the [terminal dashboard guide](deploy/terminal-dashboard/README.md) for
SSH prerequisites, native VM launch commands, and recorded operation. The
[original server stage](https://github.com/troney9538/AegisRoute/blob/b1b6626fb62e8b5b958611fff40243878315f7ca/deploy/native-mesh/SERVER_STAGE.md) and
[client](https://github.com/troney9538/AegisRoute/blob/b1b6626fb62e8b5b958611fff40243878315f7ca/deploy/native-client-entry/Connect_AegisRoute_Client.ps1) and
[destination](https://github.com/troney9538/AegisRoute/blob/b1b6626fb62e8b5b958611fff40243878315f7ca/deploy/native-destination-entry/Connect_AegisRoute_Destination.ps1)
connection stages document the historical lab bootstrap and its inputs.
Reproducing the full Generation 3 topology and trust configuration from clean
VMs remains open.

### Live demo

On the client dashboard, run **N** for ordinary SFTP, then **S** for
protected SFTP using the same file. On the server dashboard, watch the active
run and match each protected entry port to its endpoint receipt. **H** runs
protected HTTP. **P** runs protected HTTP and checks the proof
application's status-page exposure, distinct-domain route admission, and
relay-account power-telemetry permissions. The receipts describe the
tested configuration and policy cases.

## Research scope and open work

- E/F reserve infrastructure is staged. End-to-end emergency failover
  validation remains open.
- Endpoint IPv6 masking, DNS leak checks, and broader traffic analysis remain
  open.
- Automatic quarantine, recovery, and advisory ML experiments remain research
  work. Deterministic policy controls route eligibility and authorization.
  Keep private keys, credentials, and decrypted application payloads outside
  analytic inputs.
- General deployment and independent security review remain open. The
  repository is intended for controlled research in an isolated lab.

## Build and verification

The [verified Generation 3 source](https://github.com/troney9538/AegisRoute/tree/b1b6626fb62e8b5b958611fff40243878315f7ca)
uses C++23, CMake 3.25 or newer, and OpenSSL with the required primitives and
provider support. Its local regression gate is `./scripts/verify-regression.sh`.
See the [development verification policy](https://github.com/troney9538/AegisRoute/blob/b1b6626fb62e8b5b958611fff40243878315f7ca/docs/DEVELOPMENT_VERIFICATION.md)
for the test manifest and release criteria. An earlier component baseline
passed all 25 registered tests before hybrid transcript integration.

## SQLite Persistent Security-State Storage

AegisRoute includes experimental SQLite persistence for control-plane
security state, including health-report replay protection, epoch
history, and relay authorization.

The subsystem uses C++23 and SQLite3.

### Database Schema

- V1: Initial persistent health-report replay state.
- V2: Adds epoch-history and relay-authorization structures.

V1-to-V2 migration is explicit. Provisioning does not automatically
migrate an existing database.

### Storage Security Policy

Database provisioning and migration require an explicitly supplied
storage-policy configuration file.

The configuration loader enforces:

- An absolute, normalized configuration path.
- Root-owned configuration directories and path ancestors.
- A root-owned regular configuration file.
- Rejection of symbolic links in the configuration path.
- Rejection of group- or other-writable configuration files and
  path ancestors.
- Exactly one hard link for the configuration file.
- A maximum configuration size of 16 KiB.
- A database-owner UID matching the process effective UID.

Supported configuration directives:

- database_owner_uid (required)
- trusted_administrator_uid (optional)
- approved_administrative_path (repeatable)

Approved administrative paths require a trusted administrator UID.

The configuration must be installed and protected by an authorized
administrator. The database service account must not be able to
modify the configuration.

### Database Provisioning

CMake target: aegis-db-provision

Command syntax:

    aegis-db-provision --config /absolute/path/storage-policy.conf --create /absolute/path/replay.db

The process must execute under the UID authorized by the storage
policy.

### Explicit Database Migration

CMake target: aegis-db-migrate

Command syntax:

    aegis-db-migrate --config /absolute/path/storage-policy.conf --migrate /absolute/path/replay.db

Migration must occur only during an authorized maintenance operation,
after application compatibility has been verified and an appropriate
database backup has been preserved.

Do not migrate an operational V1 database while its controller still
requires the V1 schema.

### SQLite Integration Validation

The configuration-driven provisioner and migrator have been tested
in isolated laboratory environments.

Completed validation includes:

- Strict C++23 compilation through the project CMake configuration.
- Storage-policy parser and filesystem security rejection tests.
- Rejection of untrusted, mismatched-UID, symbolic-link, and
  group/other-writable configuration files.
- Provisioning of disposable V1 SQLite databases.
- Explicit V1-to-V2 migration.
- Preservation of three synthetic replay-state records.
- SQLite integrity verification.
- Verification of required V2 tables and index.
- Verification of database ownership and mode 0600.

These tests do not establish production readiness or comprehensive
security assurance.

At this SQLite checkpoint, the isolated CMake configuration registered 29
CTest tests. The project built and all 29 tests passed.

The SQLite-specific security, provisioning, and migration checks
were performed separately and are not included in the 29 CTest tests.

The operational controller database remained on V1 at this checkpoint.
Verify the deployed schema and application compatibility before planning a
migration.
