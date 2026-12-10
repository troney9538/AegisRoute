# Reserve route admission

Policy has a separate local operation for reserve routes. AGP1, AGP2, and existing grant requests retain normal-mode admission. The reserve operation is scoped to the existing local, service-UID-checked Policy socket. Controller allocation and credential issuance still need to consume and revalidate the reserve decision before E/F can carry traffic.

## Authorization window

Policy enables this operation through the optional `AEGIS_POLICY_RESERVE_WINDOW` setting. The setting points to an absolute normalized path. The existing root-owned file reader rejects symlinks and writable ancestors. Policy reads the current file for every reserve request. A missing, malformed, or expired file produces a denial.

The file has four newline-terminated lines in this order. The three values are unsigned decimal integers. Times are Unix seconds and a window lasts at most 300 seconds.

```text
version=1
inventory_generation=GENERATION
issued_at=ISSUED_AT
expires_at=EXPIRES_AT
```

The requested generation must match the Policy window and Policy's current signed inventory. The route must satisfy the existing distinct-domain and fresh, instance-bound health requirements. E/F fill only the shortfall in usable A–D domains. One unavailable relay in a domain that still has an eligible alternate does not count as a lost domain.

## Socket request

Send the eight-byte header `AGV1 01 01 00 00`, an eight-byte unsigned big-endian inventory generation, and one complete AGP2 route request. Close the write half after the request. An `AGVR` reply carries version `1`, a decision byte (`0` for approval and `1` for denial), and two reserved zero bytes. Two eight-byte unsigned big-endian fields carry the approved generation and Unix expiry. Both fields are zero on denial.

## Trust publication

The root publication config can opt into additional pins with `reserve_relay_count` in the range 0–6. Its `relay_count` must equal 12 plus that value. Every entry still needs an explicit ID, instance and unique hybrid pin. The sequence store continues to key counters by relay ID. Deployments without `reserve_relay_count` retain the existing 12-entry contract.

## Acceptance status

Run `aegis-reserve-route-policy-test` for time, generation, health and domain checks. Run `aegis-reserve-policy-socket-integration-test` as UID 10001 for the local Policy wire and revocation checks. Re-run the existing Policy socket integration in normal mode.

Before live E/F use, bind a current Policy decision to the retained Controller allocation and its direction. Recheck it before each credential or terminal release and cap each signed credential at the approved expiry. Live E/F also needs signed inventory and health, continuity of Trust publication counters, and trusted entry and terminal transport mappings. Emergency TLS admission remains a separate policy decision.
