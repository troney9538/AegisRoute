# AegisRoute terminal dashboard

Run from Windows PowerShell with Python 3.10 or later and the existing OpenSSH client. The dashboard uses the lab's existing SSH hosts and trusted host keys for read-only VM status and proof receipt queries. Recorded mode works without VM access.

```powershell
python -B 'C:\workspace\AegisRoute-ccc6806\deploy\terminal-dashboard\dashboard.py' --view client
```

- **1–4** switch between client, server, destination, and evaluation.
- **R** refreshes status. **Q** exits.
- **V** arms or stops the temporary VPN selector for the lab SFTP endpoint. The **Client VPN** line beside the menu reports the verified VM state. Enter the VM sudo passwords when prompted.
- **N** sends the shared 4 MiB SFTP test file through the ordinary lab routers. The client switches an armed selector off and verifies **VPN OFF** before starting.
- **S** sends the same file over Aegis SFTP. The client arms the selector if needed and verifies **VPN ON** before starting. The protected peer and selector retire after the run or their deadlines.
- **H** runs the protected HTTP request from the client VM and verifies the destination response.
- **D** in the client view runs the existing protected SFTP presentation script with its normal VM prompts. It defaults to `C:\workspace\Run-AegisRouteProtectedSftp.ps1`. Use `--demo-runner` if that script lives elsewhere.
- **P** runs protected HTTP followed by the route and exposure checks. The client and evaluation views can start this action.
- **O** opens a separate operator PowerShell session. The dashboard does not record command input.
- **[ or ]** changes the selected paper-mapped scenario in the evaluation view.
- **T** in the evaluation view runs the local TLS endpoint identity checks. Install the OpenSSL CLI on that host.

The live client menu and watched server view refresh in place. The menu, client VPN state, and selected action stay visible below the receipts. The selected action's panel moves to the top of the feed. Press one key in Windows Terminal. On Windows, runner output and VM prompts open in a separate console that closes when the script exits. The dashboard stays open and displays the result. Use `--plain` for same-window prompts and scrolling output, or `--once` for a full snapshot. The other interactive views use a key followed by Enter. To rehearse with recorded receipts, use `--recorded --once` or interactive `--recorded`.

Open a second PowerShell window for the server view while sending traffic from the client menu.

```powershell
python -B 'C:\workspace\AegisRoute-ccc6806\deploy\terminal-dashboard\dashboard.py' --view server --watch 5
```

The server view shows the client VPN state, the selected action, and its progress. Selecting a new test clears the previous test from the feed. The view then shows only the live receipts with that test's exact proof tag. Receipt updates follow the server refresh interval.

## Run directly on the lab VMs

Run the role installers from Windows PowerShell with the existing trusted SSH
connections for the prepared Generation 3 lab. Use `-PreflightOnly` to check
the runtime without copying dashboard files.

```powershell
& './deploy/Install-AegisRouteServer.ps1'
& './deploy/Install-AegisRouteClient.ps1'
& './deploy/Install-AegisRouteDestination.ps1'
```

The dashboard tools install in `~/.local/share/aegisroute-dashboard` on each VM.
The server check covers the primary services and listener banks. The client
and destination checks cover the native boundary, pinned Generation 3 map,
peer executables, and proof inputs. Prepare the base runtime and retained
proof inputs before using these scripts.

The client runs the live test menus with PowerShell (`pwsh`). The server view
reads live receipts from both endpoints. For the documented VM addresses and
management routes, the SSH setup script verifies the routes and prepares the
required dashboard SSH trust:

```powershell
& './deploy/terminal-dashboard/Enable-AegisRouteDashboardSsh.ps1'
```

The combined client/server installer is also available for dashboard-only
setup and SSH diagnostics.

```powershell
& './deploy/terminal-dashboard/Install-AegisRouteDashboards.ps1'
```

Launch each view as the lab operator on its respective VM.

```sh
# Client VM
python3 -B "$HOME/.local/share/aegisroute-dashboard/dashboard.py" --view client

# Aegis server VM
python3 -B "$HOME/.local/share/aegisroute-dashboard/dashboard.py" --view server --watch 5

# Destination VM snapshot
python3 -B "$HOME/.local/share/aegisroute-dashboard/dashboard.py" --view destination --once
```

## Route and exposure checks

| Risk shown in the dashboard | What the live check verifies |
| --- | --- |
| Status-page exposure | Checks `/server-status` on the destination's loopback HTTP listener. HTTP 403 reports access forbidden. HTTP 404 reports an absent route. Other responses are flagged for review. |
| Same-domain relay concentration | Confirms the live route policy approves the tested three- and four-hop candidates with distinct domains and rejects the tested repeated-domain candidate. This is a route-admission check. |
| Power telemetry access audit | Reports apparent readability of the RAPL and MSR paths visible to the C1 and D1 relay service accounts. This is a permissions audit. Readable paths are flagged for review. Missing paths or a failed audit are reported as unavailable. |

The protected HTTP receipt shows the peer observed by the destination application separately. The evidence applies to the listener, policy cases, and relay accounts exercised by this run.

## Evidence scope

VM status is sampled at the displayed UTC time. The event feed can show a retained proof receipt even after its circuit has retired. The ordinary SFTP and onion HTTP results are separately named recorded runs. The VPN badge applies to the verified IPv4 selector for the lab SFTP endpoint. ON requires a current selector heartbeat, the loopback peer, an active server window, and a prepared destination boundary. The encrypted circuits are confirmed during Transfer. WAITING indicates a running or starting proof whose armed state cannot currently be verified. A key-confirmation event is metadata only. No key material or packet payload is displayed.

The full presentation command arms, runs and cleans up a protected SFTP proof. The menu uses the same bounded runner for manual arm, transfer and stop. Host-wide routing and DNS are outside the selector's scope.

To view a passive capture summary from the evaluation VM:

```powershell
python -B 'C:\workspace\AegisRoute-ccc6806\deploy\terminal-dashboard\dashboard.py' `
    --view evaluation --recorded --observation 'C:\workspace\client-link-summary.json'
```

See [Evaluation VM setup](EVALUATION_VM.md) for the capture and evidence workflow.
