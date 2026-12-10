# Live Generation 3 primary proof

**Status: In progress.** On December 10, 2026, live Hyper-V proofs ran on
the 12 A-D primary relays with Generation 3 entry maps. The HTTP and SFTP
proof windows restored all four authorization roles to DENY. Both endpoint
workers cleaned up successfully in both runs.

| Check | Receipt | Observed result |
| --- | --- | --- |
| IPv6 relay transport | `aegis-primary-ipv6.qJ1z7d` | C1 to D1 and D1 to C1 authenticated as the relay service UID. Controller health reported 12 relays and both three- and four-hop eligibility. |
| Protected HTTP | `361dfb7731ed` | A 59-byte request traveled outbound via A3-STAGED, C1 and B3-STAGED. The 2,391-byte HTTP response traveled via A2-STAGED, B2-STAGED, D2 and C3. Both terminal claims were durable. |
| Protected IPv4 SFTP | `9e21a4636fe2` | A 4,194,304-byte file uploaded and downloaded intact. Signed routes contained three outbound and four return hops. Destination SSH recorded `10.52.0.10` as the app-facing source. |

The IPv6 proof ran at 11:08:37 a.m. Central on December 10. The probe
looked up logical relay endpoints in the deployed transport table, which
selected the mesh routers. IPv6 evidence covers relay transport between
C1 and D1. Endpoint IPv6 masking and DNS leak checks remain open.

The client verified the 2,240-byte HTTP body with SHA-256
`296a6720e16944a4d412254481a938f743cb908b9ad0c59a255056c3ecb92c5a`.
The destination journal showed `127.0.0.1` as the HTTP app peer. The
operator's console observed the destination boundary peer `10.52.0.1`
and the client boundary peer `10.51.0.1` during the accepted connections.
The original response body was recovered by digest, and the destination
HTTP proof service was enabled at boot and bound to `127.0.0.1:18080`.

The SFTP upload and download both matched SHA-256
`dbcdddaef42df16c7f85c0261890645f2a19946259e2a2dececcf9dcf9494307`.
The SFTP source receipt applies to destination SSH for this run. The E/F
reserve paths remain outside the Generation 3 primary proof.
