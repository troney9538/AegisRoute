# AegisRoute evaluation VM

This VM observes the private lab and collects evidence for the paper-mapped experiments. Its captures record metadata. The existing operator session controls authorized workload, service interruption and restoration. Live exploit reproduction is a separate rubric requirement and is not performed by these tools.

## Hyper-V specification

| Setting | Suggested configuration |
|---|---|
| VM name | `AegisRoute-Evaluation` |
| OS and generation | Generation 2, a supported Fedora Server x86-64 minimal install. Use the Microsoft UEFI Certificate Authority Secure Boot template appropriate for the installed Fedora ISO. |
| CPU and RAM | 2 vCPU and 4 GiB fixed RAM |
| Disk | 32 GiB dynamically expanding VHDX. Save only metadata and summaries for this workflow. |
| NICs | Two monitor-only virtual adapters on the lab switches. Add each with a distinct Hyper-V name and record its MAC. Leave both guest interfaces unnumbered with IPv4 and IPv6 autoconfiguration disabled. |
| Access | Hyper-V console for administration. Install Python 3, OpenSSL, iproute and TShark (Fedora package `wireshark-cli`) during setup. Take a clean checkpoint after setup. |

On the Windows host, verify current switches and identify the exact server-side adapters by switch and MAC before configuring mirroring:

```powershell
Get-VMSwitch | Select-Object Name, SwitchType
Get-VMNetworkAdapter -All |
    Where-Object SwitchName -in 'AEGIS-CLIENT','AEGIS-SERVER' |
    Format-Table VMName, Name, SwitchName, MacAddress, PortMirroringMode
```

| Historically observed lab switch | Mirror source | Evaluation VM mirror destination |
|---|---|---|
| `AEGIS-CLIENT` | Server `eth1` / `10.51.0.1`, historical MAC `00:15:5D:01:49:2D`. Client peer `10.51.0.10`. | `monitor-client`, attached to the same switch |
| `AEGIS-SERVER` | Server `eth2` / `10.52.0.1`, historical MAC `00:15:5D:01:49:2E`. Destination peer `10.52.0.10`. | `monitor-destination`, attached to the same switch |

Set one verified server-side lab adapter per link to Port Mirroring **Source** and its matching evaluation adapter to **Destination**. Verify the switch type, MAC and VLAN in the actual VM configuration. The client and destination lab sides require separate mirror adapters. Keep the management and Internet/update switches outside the capture scope. Record prior mirror modes so they can be restored after the experiment. [Microsoft Hyper-V port mirroring documentation](https://learn.microsoft.com/powershell/module/hyper-v/set-vmnetworkadapter)

The monitor sees the selected Hyper-V links. Report endpoint DNS or IPv6 egress beyond those links from separately scoped evidence on the originating VM. A monitor receipt alone cannot establish the absence of traffic it could not see.

## Collect and review

Use the real Linux interface name and the confirmed monitor adapter MAC for the selected link. Start both captures in separate VM console sessions for a paired run. Run the corresponding ordinary or protected workload from the authorized operator session inside that capture window.

```bash
python3 observe_lab.py capture --role client --interface "$MONITOR_IF" \
  --expected-mac "$MONITOR_MAC" --isolated-monitor --seconds 20 --frames 10000 \
  --run-id "$LAB_RUN_ID" --output client-link.tsv >client-link-summary.json
```

Use `--role destination` for the destination link. Use `python3 observe_lab.py summarize client-link.tsv` to regenerate the JSON later. Keep the capture window, link, run ID, and experiment conditions in the ledger. Import the summary JSON with dashboard `--view evaluation --observation PATH`. For a packet-count limit or capture drops, record the limit or drop count as part of the result. A capture with unknown drop count still has that limitation.

## Paper-mapped scenarios

| Project paper | Lab operation | Evidence |
|---|---|---|
| *Tor: The Second-Generation Onion Router*; *Avoiding the Man on the Wire* | Compare the same known HTTP or SFTP workload in ordinary and protected modes. | Signed outbound and return routes, first/last relay domains, application-visible source, bytes and SHA-256. A centralized Hyper-V host scopes the result to the lab. |
| Murdoch and Danezis, *Low-Cost Traffic Analysis of Tor*; Kwon et al., *Circuit Fingerprinting Attacks* | Collect passive records for labeled lab runs at the two monitor links. | Timestamp, length, direction and inter-arrival distributions, capture scope, drops where available, and known run IDs. |
| Borisov et al., *Denial of Service or Denial of Security?*; Evans et al., *A Practical Congestion Attack on Tor Using Long Paths* | Observe a controlled administrative relay or service outage and restoration with a normal workload. | Failed or retried transfers, selected reserve or fail-closed status, route diversity before and after, and observed restoration time. Label the intervention as an administrative outage. |
| *Counter-RAPTOR* | Compare recorded route traces with Policy decisions in an isolated fixture. | Route-change alert and observed eligibility or denial. Record whether evidence is a fixture or AS/BGP trace. |
| *TAKEDOWN2026* | Review the owned application's intended HTTP status exposure, response headers and sanitized logs. | Observed service reachability and application classification from each authorized viewpoint. |
| *A Formal Security Analysis of the Signal Messaging Protocol*; ML-KEM side-channel study (DOI `10.1145/3770743.3803949`) | Review known isolated authorization, replay and expiry decisions and measure benign session setup latency. | Authentication and recovery events, version provenance, and measured timing. Network timing alone cannot establish constant-time behavior or power-leakage resistance. |

For each run, record the paper and section, UTC start/end, run ID, vSwitch and MAC, link visibility, baseline, workload, event/route identifiers, observed result, and the SHA-256 of exported evidence. Keep the paper's original method and the lab analogue identified in the report.

## Endpoint identity demo on the evaluation VM

Copy the dashboard directory to the VM during setup. From that directory run `python3 dashboard.py --view evaluation --recorded` and select **T** or run `python3 verify_endpoint_identity.py`. The fixture runs on VM loopback and generates temporary TLS identities. It verifies success for the expected identity and rejects an untrusted issuer and a hostname mismatch. Report the result as a TLS certificate validation fixture. The lab mirror interface can independently show packet metadata for the ordinary or protected transport run.
