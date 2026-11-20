# AegisRoute

AegisRoute is an experimental secure-communications research platform inspired
by onion-routing architectures.

## Research Goals

AegisRoute is being developed to study:

- multi-hop encrypted communication
- layered onion-style encryption
- relay and route isolation
- attack detection and telemetry
- compromised-relay quarantine
- circuit reconstruction
- fresh cryptographic state after route changes
- AI/ML-assisted defensive analysis

AegisRoute is a research extension and is not an implementation of the Tor
network or Tor protocol.

## Architecture

The experimental data path is designed around multiple isolated relay domains:

Client -> Entry -> Domain A -> Domain B -> Domain C -> Domain D -> Exit -> Server

A standby Domain E is reserved for recovery experiments.

Domain routing and relay processing are intentionally separated. Router
components provide controlled network transport between experimental networks,
while relay components implement AegisRoute protocol and cryptographic
processing.

## Implementation

### C++

The C++ data plane will implement:

- client processing
- relay processing
- protocol cells
- circuit state
- onion encapsulation
- cryptographic operations
- sequence and replay protection

### Python

The Python control and research plane will implement:

- controller services
- relay directory and trust information
- telemetry collection
- security analysis
- experiment orchestration
- AI/ML integration

## Cryptographic Architecture

AegisRoute is developing a mandatory hybrid classical/post-quantum
cryptographic architecture.

### Implemented Cryptographic Components

The C++ cryptographic library includes:

- X25519 elliptic-curve key agreement
- ML-KEM-768 post-quantum key encapsulation
- Ed25519 digital signatures
- ML-DSA-65 post-quantum digital signatures
- mandatory dual-signature signing and verification
- HKDF-SHA-256 key derivation
- transcript-bound hybrid traffic-key derivation
- separate forward and reverse traffic keys
- ChaCha20-Poly1305 authenticated encryption
- onion-layer encryption and decryption components
- secure-buffer cleanup for supported sensitive values

The hybrid key schedule combines X25519 and ML-KEM-768 shared secrets.
Both contributions are mandatory; classical-only fallback is not an
acceptable completed hybrid handshake.

Hybrid signature verification requires successful verification of both
Ed25519 and ML-DSA-65 signatures.

Cryptographic primitives use vetted library APIs, including OpenSSL,
rather than custom cryptographic primitive implementations.

### Development Status

The cryptographic components above are implemented and tested individually,
but they are not yet integrated into a complete authenticated hybrid
relay handshake.

The existing runtime circuit handshake remains an experimental
X25519-only implementation.

The following security capabilities are still under development:

- canonical hybrid handshake transcript construction and validation
- trusted relay identity and public-key distribution
- transcript-bound relay authentication
- mandatory hybrid key exchange in the runtime handshake
- explicit handshake key confirmation
- completed bidirectional encrypted circuit transport
- runtime replay protection and rekeying
- authenticated multi-domain circuit extension
- automatic compromised-relay quarantine and circuit recovery

The hybrid transcript interface and hashing implementation are currently
under development and have not yet been integrated into the regression suite.

AegisRoute must not be treated as a production-ready VPN or anonymity
system.

## Testing

The committed development baseline contains 25 registered CTest tests.

At the latest completed full regression run:

- 25 tests passed
- 0 tests failed
- registered test identities matched the expected manifest
- the complete CMake project built successfully

This test result applies to the committed baseline before the current
uncommitted hybrid transcript implementation.

Passing component tests does not establish end-to-end protocol security,
anonymity, or resistance to active network attacks.

## Security Boundary

AI/ML components are advisory.

Deterministic AegisRoute security policy remains responsible for decisions such
as relay quarantine, route eligibility, circuit replacement, and recovery.

AI/ML components must not receive private cryptographic keys, credentials, or
protected decrypted payloads.

## Laboratory Use

AegisRoute is intended for controlled cybersecurity and cryptography research
inside an isolated, user-owned laboratory environment.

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

The isolated CMake configuration registers 29 CTest tests.
The complete CMake project was successfully built, and all 29
registered regression tests passed with zero failures.

The SQLite-specific security, provisioning, and migration checks
were performed separately and are not included in the 29 CTest tests.

The operational controller database remains on V1 pending a separately
authorized compatibility review and migration.
