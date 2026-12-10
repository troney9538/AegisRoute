# Reserve Policy Fedora validation

On December 10, 2026, the reserve Policy changes built against `ccc680648cf7499e1784d8a7ed94548c87ad7f49` on the Fedora server in an isolated test directory. The patch SHA-256 was `2948cbd0f66781555199e0668a8261380d14d4e3eb2319ad22965761a7470eb5`.

| Check | Observed result |
|---|---|
| Policy and Trust executables | Build passed |
| Route protocol v2 and reserve Policy unit tests | 2 passed |
| Normal Policy socket fixture as service UID 10001 | AGP1 and AGP2 approved the expected primary routes. Normal requests for E and F were denied. |
| Reserve Policy socket fixture as service UID 10001 | Policy approved the valid reserve request for the current generation and denied it with the window absent, expired, removed or on the wrong generation. Ordinary AGP2 still denied E/F with the reserve window open. |

The socket fixture exercised the reserve request with a seeded relay inventory and health observations. Live E/F readiness requires Controller authorization and expiry enforcement, signed E/F inventory and health, and verified entry, relay and boundary paths. The milestone leaves production authorization and databases untouched.
