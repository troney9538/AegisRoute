# Live Controller and Policy cutover

The live AegisRoute server recorded a successful normal-mode cutover of e1763ce19e95115e7aae2dd5779c21df64e65c79 at 2026-12-10T13:44:27Z. Reserve authorization remained disabled.

| Service | Active executable | SHA-256 |
|---|---|---|
| Policy | /usr/local/libexec/aegisroute/native-live-routes-v1/policy | f7d899ac93128062060c3a0a0d2e42b0fdbfd444ffdf78485306fe02d8d88d4d |
| Controller | /usr/local/libexec/aegisroute/native-live-routes-v1/controller | c7010ab4a98b6dceb39f54ada058d2cc3935323622577ee3f37abc7bf620e438 |

The read-only Controller status reported generation 1, 12 signed relay health observations, eligible three- and four-hop routes, and zero credentials issued by the probe. The Policy and Controller health replay counters, reporter counter and Trust publication counters each advanced by 12 without regression. All four authorization roles remained at DENY. The running Publisher verified 12 fresh signed DENY snapshots and retained the same executable and process during the upgrade.

This receipt covers the live control-plane cutover. Post-cutover application payloads, live E/F activation, emergency transport and recovery, and reboot behavior await separate Hyper-V evidence.
