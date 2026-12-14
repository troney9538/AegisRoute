AegisRoute server-only deployment stage

Run Build_AegisRoute_Server.ps1 in Windows PowerShell. It connects only to
troney@10.50.0.10 and requests administrative sudo on that server. No SSH/SCP
connection is made to the client or destination VM. No VM service is started.

The latest combined attempt passed compilation and all eight C++ regressions;
both VM service UIDs/GIDs were verified. Deployment rolled back before native
relay replacement when the bridge firewall query returned exit2 and "no zone"
on stderr. This package handles that exact result on either stdout or stderr,
validates the default zone and keeps other errors fatal. Twenty simulated helper
outcomes cover both server and VM helper code. No broad forwarding change is made.

The server stage rebuilds the image, creates 12 native relays and 92 opaque
stream-router services, then checks 288 fresh pinned hybrid relay responses
(12 sources x12 targets xIPv4/IPv6) and12 unestablished-data rejections. Private
key ownership, durable deny authorization, unchanged allocation counts, legacy
relay running states, routing and kernel forwarding are checked. Existing legacy
containers remain running; the four stopped old native candidates are backed up.
Failure stops/removes only the new deployment and restores those candidates.

After successful server checks the new server units and Trust publisher are
boot-enabled. The receipt status is SERVER_MESH_ENABLED_BOUNDARIES_PENDING and
vm_checks_pending is true. Relay readiness signatures establish network reachability
and endpoint identity; they do not prove circuit payload delivery. Host entry and
edge/exit transport listeners are prepared, but their VM proofs are deliberately
not run. Client/edge/exit authorization stays DENIED; VPN payload remains off.

This is a supervised morning run, not an unattended overnight deployment.
The assistant has validated package syntax, checksums and simulated orchestration;
Fedora compilation and actual mesh verification are performed by this runner.
Checkpoints remain under /home/troney/aegis-native-mesh.*. The result is copied to
the Windows project as aegis-native-mesh-result.json. Failed deployment logs are
kept in that server checkpoint. Existing-deployment guards require inspection,
not blind replacement, if a receipt already exists.

Next: review server result, connect the prepared client and destination in
separate stages, verify credential-backed circuits and payloads, then prepare
the requested Git checkpoint push. This runner does not commit or push. Never
commit private keys, replay databases, operational state or raw checkpoints.
