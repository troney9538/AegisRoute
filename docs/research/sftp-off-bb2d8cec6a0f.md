# SFTP baseline with VPN OFF

Run `bb2d8cec6a0f` completed an authenticated upload and download from the
actual client VM. Both the destination upload and client download
verified as 4,194,304 bytes with SHA-256
`dbcdddaef42df16c7f85c0261890645f2a19946259e2a2dececcf9dcf9494307`.

| Role | Lab address or listener |
|---|---|
| Client source on eth0 | `10.51.0.10` |
| Ordinary entry router | `10.51.0.1:17222` |
| Ordinary exit router | `10.52.0.1:17223` |
| Destination SSH | `10.52.0.10:22` |

The SSH host key was pinned from the destination's public key over the
existing management connection. The application transfer used the lab
entry and exit. The ordinary routers forwarded the end-to-end SSH
stream using the checked-in profiles. The SSH service authenticated the
client, and SFTP exited zero. This run establishes the OFF baseline.
The protected repeat must use the same endpoint and file.
