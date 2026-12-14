# Reserve route admission

Policy has a separate local operation for reserve routes. AGP1, AGP2, and existing grant requests retain normal-mode admission. The reserve operation is scoped to the existing local, service-UID-checked Policy socket.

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

## Controller admission

`AEGIS_NATIVE_REMOTE_RESERVE=1` is an explicit Controller service setting that requires native remote control. With the setting absent, the Controller allocates only from primary domains. With it enabled, an authenticated transaction can request reserve admission when the Controller cannot select an eligible normal route. Policy independently validates the shortage and the exact route. Legacy remote allocation and local enrollment use normal admission.

The Controller retains the approved generation and expiry with the direction's allocation and rechecks the approval during issuance and boundary delivery. Signed grants, allocation contexts and terminal authorizations end by the approved deadline. An independent return tied to a reserve parent must also pass the parent's current authorization check, even when the return uses a primary route. Give each newly issued window a unique generation-and-expiry pair. Removing the window denies new issuance and delivery. Previously issued credentials remain subject to their signed expiry and existing retirement checks.

Run `aegis-native-controller-positive-test` as UID 10001 to exercise reserve selection, signed expiry and revalidation under an isolated Policy socket. Live E/F deployment also needs signed inventory and health, Trust publication counter continuity, and trusted entry and terminal transport mappings. Emergency TLS admission remains a separate policy decision.
