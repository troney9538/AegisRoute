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

## Cryptographic Direction

The planned cryptographic architecture is:

X25519 -> HKDF-SHA-256 -> ChaCha20-Poly1305

Cryptographic operations will use vetted cryptographic library APIs rather than
custom implementations of cryptographic primitives.

## Security Boundary

AI/ML components are advisory.

Deterministic AegisRoute security policy remains responsible for decisions such
as relay quarantine, route eligibility, circuit replacement, and recovery.

AI/ML components must not receive private cryptographic keys, credentials, or
protected decrypted payloads.

## Laboratory Use

AegisRoute is intended for controlled cybersecurity and cryptography research
inside an isolated, user-owned laboratory environment.
