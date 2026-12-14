# Reserve Controller Fedora validation

On December 10, 2026, an isolated Fedora build validated the reserve Controller patch against `2bf4e7cc651374c347944b85c2c4ed62c43c2d4e`. The patch SHA-256 was `20152cb6ebbf577c7127f1c6de32c9cfbfd3c0abd62f1e2d32bade4536245eb7`.

| Check | Observed result |
|---|---|
| CTest | Five tests passed covering reserve Policy, route protocol, native allocation, grant issuance, and boundary delivery. |
| Normal and reserve Policy sockets, service UID 10001 | Primary AGP1/AGP2 requests passed. Normal requests for E/F were denied. The reserve request required a current window and matching generation. |
| Controller positive fixture, service UID 10001 | 641 assertions passed. The Controller preferred a usable primary route. A shortage required explicit opt-in and Policy approval. Signed hop and terminal credentials obeyed the approved deadline. Window replacement and removal denied revalidation. |

The fixtures used seeded relay inventory and health observations. Live E/F deployment, path validation, failover, and restoration require separate Hyper-V evidence.
