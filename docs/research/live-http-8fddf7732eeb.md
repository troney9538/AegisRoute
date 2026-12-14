# Live bidirectional HTTP proof

Run `8fddf7732eeb` passed on the live Hyper-V VMs.

| Direction | Confirmed relays | Application evidence |
|---|---|---|
| Outbound | D1, A3-STAGED, C1 | Destination accepted 59 request bytes |
| Return | C2, A1-STAGED, B1-STAGED, D3 | Client accepted HTTP 200 with 2,240 response body bytes |

Client-verified body SHA-256:
`296a6720e16944a4d412254481a938f743cb908b9ad0c59a255056c3ecb92c5a`

Verified v5 proof peer SHA-256:
`87c3d47fb5cf220c765fe4815931e46d692193027650c5f9e46e08210d6fa12a`

The destination independently originated the return. Both endpoint readiness
services recovered, and all four authorization roles returned to DENY.

The proof used management SSH for receipt signaling before circuit retirement.
The HTTP request and response traveled through the live onion circuits. This
checkpoint covers plain HTTP and uses the managed peer as a proof harness.
Native forwarding order, HTTPS, and the VPN and SFTP have separate live
acceptance gates.
