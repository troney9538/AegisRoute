# Generation 3 reporter expiry and HTTP recovery

This note records two separate HTTP attempts from December 12, 2026, on the
three-VM Generation 3 lab. The [December 10 milestone][gen3] records the
original successful run and supplies the source baseline. The December 12
results come from the server journal, paired endpoint and authorization
receipts, and the run manifest.

## Expired reporter credential

| Observation | Result |
| --- | --- |
| Reporter credential validity | The active version 2 had expired on December 11 at 02:38:48 UTC in both Policy and the Controller. |
| Reporter scheduling | The refresh timer remained active. Both consumers rejected submitted signed health reports. |
| HTTP attempt `f969def24c97` | The Controller rejected the session at 23:04:16 UTC with zero credentials issued. The transfer stopped before destination boundary authorization. |
| Subsequent Controller status | Generation 3 had zero accepted relay-health entries and zero eligible three- or four-hop routes. |
| Cleanup | Both endpoints cleaned up and the server restored the client, edge, exit, and HTTP return roles to DENY. |

## Manual recovery

At about 23:32 UTC the operator appended a 24-hour version 3 reporter
credential to both stores. The renewal retained the registered public keys,
reporting epoch, and existing replay counters. The new v3 scope covered the
12 primary relays. The immediate Controller check still showed zero eligible
routes.

The subsequent HTTP attempt `a5ecb186341e` ran from 23:32:55 to 23:33:20 UTC.
The outbound circuit used three relays and the independently allocated
return circuit used four. Relay receipts confirmed the hybrid handshakes.
The client verified HTTP 200 and the 2,240-byte response body. The destination
journal recorded application peer `127.0.0.1`. Both endpoints ended
successfully and the server restored all four authorization roles to DENY.

`SHA-256: 296a6720e16944a4d412254481a938f743cb908b9ad0c59a255056c3ecb92c5a`

A directory-watch allocation warning appeared during both HTTP attempts.
The signed-health rejection and application results described above come
from independent receipts.

## Preventive maintenance

The [optional scheduled renewal][renewal] is a separate change. The successful
repeat followed **manual** renewal. Scheduled renewal across an expiration
boundary or a server reboot still needs live validation.

[gen3]: https://github.com/troney9538/AegisRoute/blob/b1b6626fb62e8b5b958611fff40243878315f7ca/docs/research/live-primary-generation-three.md
[renewal]: ../../deploy/runtime/README.md#keep-generation-3-health-reporting-active
