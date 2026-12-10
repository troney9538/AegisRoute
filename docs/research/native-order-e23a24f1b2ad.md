# Native forwarding order live proof

Run `e23a24f1b2ad` passed with the v4 managed peer. Management SSH
coordinated boundary readiness. No management receipt was used for
retirement. The destination originated the return. The client verified
HTTP 200 and 2,240 response body bytes with SHA-256
`296a6720e16944a4d412254481a938f743cb908b9ad0c59a255056c3ecb92c5a`.
Both readiness services recovered and all four authorization roles returned
to DENY.

All 12 relays ran the candidate whose relay binary SHA-256 was
`34a6147eff24044b7435a10b8fbd87ec151b528df389eabad2f73ce98d4991b2`.
The trace confirmed successful retirement for all seven hops. The terminal
relay sent 59 request bytes outbound and 2,376 wire bytes on return before
retirement.

| Direction | Relay | Circuit ID | Terminal send time | Retirement time |
|---|---|---|---|---|
| outbound | B3-STAGED | `5235399405582893222` | - | 2026-12-09T22:34:59.840163000-06:00 |
| outbound | A3-STAGED | `16526923802886614020` | - | 2026-12-09T22:34:59.841585000-06:00 |
| outbound | C2 | `18139361142004951395` | 2026-12-09T22:34:59.837472000-06:00 | 2026-12-09T22:34:59.842430000-06:00 |
| return | A2-STAGED | `4522252666043715036` | - | 2026-12-09T22:35:01.300320000-06:00 |
| return | B1-STAGED | `8192893909071305368` | - | 2026-12-09T22:35:01.300746000-06:00 |
| return | C1 | `1603196094731254311` | - | 2026-12-09T22:35:01.301090000-06:00 |
| return | D3 | `12509956040729783059` | 2026-12-09T22:35:01.298393000-06:00 | 2026-12-09T22:35:01.301928000-06:00 |
