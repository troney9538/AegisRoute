# Install AegisRoute on a new VM

This installer builds and installs AegisRoute runtime binaries from the pinned
[Generation 3 source milestone](https://github.com/troney9538/AegisRoute/commit/b1b6626fb62e8b5b958611fff40243878315f7ca).
Run it separately for each role you want to set up.

## Install

Use a Fedora 45 x86-64 VM with Python 3.12 or later and an SSH account that can
run `sudo`.
From Windows PowerShell in the repository root, use your trusted SSH connection
and substitute the account and management address for each VM.

```powershell
& './deploy/runtime/Install-AegisRouteOnVm.ps1' -Target 'user@SERVER_ADDRESS' -Role server
& './deploy/runtime/Install-AegisRouteOnVm.ps1' -Target 'user@CLIENT_ADDRESS' -Role client
& './deploy/runtime/Install-AegisRouteOnVm.ps1' -Target 'user@DESTINATION_ADDRESS' -Role destination
```

Pass `-Jobs 4` to set the build parallelism. The installer installs the build
dependencies, builds the runtime for the selected role, and runs its CTest
checks. The active binaries for that role are available at
`/opt/aegisroute/<role>/current/bin`. A successful installer prints
`AEGIS_RUNTIME_INSTALLED`. To verify file ownership and checksums later, run
`python3 /path/to/staged/install_runtime.py --role client --check` on the VM.
Use the printed `AEGISROUTE_REMOTE_STAGE` directory and substitute the VM role.
Use the live lab setup below before verifying end-to-end traffic.

## Endpoint identity and readiness

The client and destination roles generate a local hybrid identity under
`/var/lib/aegis-client` or `/var/lib/aegis-destination`. If the role already has
an identity, the installer reuses it after checking ownership and permissions.
Keep the private key on its VM. The `ENDPOINT_PUBLIC_IDENTITY` line gives the
public-key path and SHA-256 fingerprint for registration on the server.

An endpoint VM can also start its local readiness service with
`-EnableReadiness`. Assign the expected address on the isolated lab interface
before enabling it. The client uses `10.51.0.10` and the destination uses
`10.52.0.10`. Readiness establishes a local listener. Use the provisioning steps
below to establish circuit trust and application authorization.

## Provision the live lab

After installing the binaries, provision the server control plane and relay
mesh for the new lab. This includes the topology and private lab networks,
service accounts and units, issuer and relay identities, trusted public pins,
signed inventory and health reporting, and the durable authorization state.
Register the client and destination public identities and configure their trust
pins and application services before attempting a transfer.

Keep the new VM on an isolated lab network while assigning addresses and testing
readiness. Preserve the existing lab's service configuration and private keys.
The [dashboard guide](../terminal-dashboard/README.md) covers the operator tools
for a provisioned lab. Its recorded results apply to the original deployment.

## Roll back the binaries

Before installing a different release, record where the role's `current`
symlink points. A binary rollback switches that symlink to a previously
installed release. Keep enrollment keys and application state intact and check
configuration compatibility before restarting a service that uses the release.
