# Remote bootstrap identity canary

Standalone C++23 identity proof canary. Build with `cmake -S cpp/bootstrap-canary -B BUILD` and `cmake --build BUILD`.

Normal project builds, relay interlocks and Controller credential issuance are unchanged. This is an explicitly bounded lab identity canary, not a VPN data transport, confidential control channel, remote enrollment service or completed onion path. Only public nonces and signatures cross the lab links. No credentials or application payloads are transmitted or stored.

The domain-separated transcript binds protocol phase, both fresh nonces, pinned peer/server key digests, peer role/identity and fixed lab IPv4 endpoints. Ed25519 and ML-DSA-65 are both required. Negative probes test captured proofs, both altered signatures, cross-role proofs and substituted expected server keys. Frames are bounded to 8192 bytes and connections to five-second deadlines. The signed receipt cannot be reused as a circuit or credential authorization.

Server runs as aegis-control UID 10001, reads the existing allocation issuer key solely for this separate identity-canary signing domain, and verifies administrator-pinned VM public keys. This does not use the allocation identity as an Edge/Exit boundary identity. VM probes run as their own registered local service accounts and bind their eth0 lab IPv4 explicitly. VM local UIDs never authenticate remote requests.

Fixed listeners: 10.51.0.1:17202 (client) and 10.52.0.1:17202 (destination); expected peer sources 10.51.0.10 and 10.52.0.10. Server laboratory interfaces eth1/eth2 correspond to eth0 on each peer VM. Server management SSH is 10.50.0.10. Internet interfaces on the two VMs remain eth1.

The setup helper starts separate transient service-account units with a 20-minute window. If firewalld is active, only exact source/destination/port runtime rules are added, with automatic timeout. Failure cleanup stops only newly created canary units and removes only rules this helper added. No permanent firewall policy or routing/DNS changes are made. Existing services/listeners are preserved.

Private keys are never packaged, copied or logged. Public server pin transfer must match the previously recorded allocation-public-key SHA-256. Peer registration and cryptographic possession proof are separate stages.
