# NetGuard-ARP-Detector · v1.0.0 · revision 2

## Overview & Problem Statement

NetGuard is a passive command-line monitor for SOC triage. It reads a capture file or receives frames from one explicitly selected interface. It reports changes in ARP claims, transport fan-out, unusual DNS labels and bursts of negative DNS responses, DHCP anomalies, IPv4 echo bursts and static binding conflicts. Each observation is a lead to investigate. It does not establish intent or prove a compromise.

Start with the built-in synthetic event replay. It uses no sockets, capture files, capture driver or elevated permissions. The tool has no transmitter, active verification, remote reporting, background service or startup task.

## Revision 2 · offline review

The CLI, dashboard and documentation are in English. See [Revision 2 notes](REVISION-2.md) for the changes and test results.

Open **DEMO-REV2.html** for the synthetic incident review. It is self-contained and does not run code or contact a service. To reproduce it from the extracted source tree with Python 3.11+ and PyYAML, choose fresh output names.

```powershell
py -3.13 -m netguard --demo-incidents --profile office --config config/synthetic.yaml --output events.jsonl --siem urgent.jsonl --dashboard review.html
```

The example contains 51 generated observations, 5 signals in 4 groups, and 3 HIGH records. Two DHCP acknowledgments belong to the same group. The demonstration uses fixed events, so different policies can change the results. The older `--demo` is unchanged. Neither demo loads the packet library.

### Segment policy and asset hints

Use one profile for one segment per run. Selection is explicit. No network discovery, interface selection or automatic segment inference occurs. Settings resolve in order from default.yaml, the selected profile, then the optional local `--config`. Each supplied field replaces the prior value, including lists and device maps. Use separate output paths for each segment. The following thresholds are illustrative.

| Profile | IPv4 echo requests per ordered pair | Inventory | Per log | Archives |
|---|---|---|---|---|
| default | 40 in 5 s | enabled, empty | 10 MiB | 5 |
| office | 24 in 5 s | enabled, empty | 8 MiB | 6 |
| guest | 60 in 5 s | disabled | 2 MiB | 3 |

The separate `config/synthetic.yaml` contains only documentation addresses and fictional bindings. It changes the echo threshold to 6 in 3 s. Never treat its server list or addresses as an operational policy.

- DHCPv4 OFFER, ACK and NAK replies are classified by server identifier (option 54). An empty trusted_servers list disables the unlisted-server verdict. A missing, invalid or repeated identifier is a separate signal. A relay source can differ from the server. Option overload is skipped. This is a consistency check, with no server authentication or lease tracking.
- ICMPv4 counts only echo requests in a moving window per source and destination. Replies and error messages do not contribute. A new signal requires a drop below the threshold. Planned monitoring can be noisy.
- Inventory compares IPv4 ARP sender claims with configured static MAC addresses. A mismatch on the first observation can be reported. Unlisted devices do not generate inventory alerts. Keep dynamic leases out of a static mapping. The independent ARP rules can fire on the same frame.
- Allowed roles are printer, server, laptop, workstation, router and sensor. Use role labels only. The optional JSONL fields expected_role and binding distinguish a static match, a conflict or an IP-only hint. A destination role is always a hint. No device identification is inferred from packet contents.

### Reviewing a run

The local HTML groups repeated signals by rule and endpoints, including client, server identifier, observed MAC, reply type and binding result when present. It shows first and last event in UTC, occurrence count, role hints and a suggested review step. It contains no endpoint addresses or packet payload. Groups are scoped to one run, with up to 128 distinct groups retained in memory. Additional unmatched events are counted separately. The JSONL records contain a random run_id and, for retained groups, incident_id. Use the pair together. The main and urgent streams share these identifiers. Treat both streams and their rotated files as sensitive when using operational inputs.

### Local retention

The default rotation limit is 10 MiB per active JSONL file. Adjust logging.max_bytes (1024 to 1073741824) and logging.backups (1 to 50). Before a complete UTF-8 line would exceed the limit, the log moves into its own sibling directory named `<log>.rotation`. Slot 1.jsonl is newest. Older slots expire at the next rotation. The current file is additional to the backup count. A single oversized line is kept whole. The two streams rotate independently. Use a private writable directory and one writer per log. Reserve the rotation directory exclusively for NetGuard. A missing marker, a link or an unexpected file there stops rotation. HTML output requires a new filename.

## Offline demonstration

With Python 3.11+ and PyYAML already available, run from the project directory:

```powershell
py -3.13 -m netguard --demo --output demo.jsonl --siem urgent.jsonl --dashboard demo.html
```

This mode uses 67 synthetic DNS and transport observations only. It never imports Scapy and cannot be combined with a capture source. With defaults, expect 27 alerts including one HIGH. For a quieter comparison, add `--config config/offline-example.yaml` and choose new output names. The same observations then produce two alerts: one client-specific NXDOMAIN burst and one HIGH. No real equipment or provider is trusted by default.

Open the HTML directly. It shows aggregate counts for this run, not the contents of previous logs. It needs no server, external assets or JavaScript. Use a new HTML filename each time. Both JSONL files append, so use separate local files for demos. The optional urgent stream is suitable for a local SIEM collector to read; NetGuard itself does not connect to a SIEM or messenger. Like the main log, this file can contain sensitive addresses. Do not mix synthetic and operational logs.

## Installation & Permissions

Use Python 3.11+ in an isolated virtual environment. From the extracted project root, run the following in a POSIX shell.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
```

On Windows use PowerShell. No activation or execution-policy change is required.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Use the available Python 3.11+ version in place of 3.12. On Windows substitute `.\.venv\Scripts\python.exe` for `python` below. For an installed command, run `python -m pip install .` inside the environment. This installs the `netguard` entry point and the default settings.

For authorized live monitoring only, use a provisioned capture host. Scapy supports native packet sockets on Linux and libpcap where available. macOS uses BPF/libpcap. Windows requires Npcap for live capture. A missing libpcap warning at startup on Windows does not prevent offline analysis. See the [Scapy installation guide](https://scapy.readthedocs.io/en/latest/installation.html).

On Linux, ask the administrator to provision [CAP_NET_RAW](https://man7.org/linux/man-pages/man7/packet.7.html) in a dedicated capture environment, or use an administrator-approved sudo policy for a trusted, protected installation. Never grant capabilities to a shared interpreter or run a user-writable checkout as root. The program does not change privileges. Use a private, trusted directory for logs. Keep real captures and alerts out of source control.

## Quick Start & CLI Usage

```sh
python samples/generate_samples.py
python -m netguard --pcap samples/normal.pcap --output normal.jsonl
python -m netguard --pcap samples/demo.pcap --output alerts.jsonl
python -m netguard --help
```

The first trace contains four benign packets. The demo has 62 frames and should add eight records to the log. Separate arp.pcap, scan.pcap and dns.pcap examples isolate each detector. Samples use documentation-only addresses and synthetic data. Existing sample files are skipped. Use a fresh checkout for a repeatable demonstration.

For an authorized capture on an already provisioned host, replace eth0 with its approved interface name.

```sh
python -m netguard --interface eth0 --config config/default.yaml --output live.jsonl
```

| Flag | Behavior |
| --- | --- |
| --demo-incidents | Replay synthetic DHCP, echo and inventory observations. Default log synthetic-incidents.jsonl. |
| --profile NAME | Select default, office or guest before local overrides. |
| --demo | Replay built-in synthetic events, no capture library. |
| --siem PATH | Append and flush only HIGH and CRITICAL alerts to a separate local JSONL file. |
| --dashboard PATH | Write a new standalone .html summary at the end of the run. |
| --pcap PATH | Stream a local PCAP in file order using capture timestamps. |
| --interface NAME | Receive visible frames until Ctrl+C. No promiscuous mode request. |
| --config PATH | Override selected YAML fields. Omitted values retain their defaults. |
| --output PATH | Append and flush one UTF-8 JSON object per alert. Default is alerts.jsonl. |
| --version | Print version and exit. |

Choose exactly one source. Inputs must be regular files. Use a dedicated output file distinct from all inputs. Repeated runs append events. Parent directories must exist. Diagnostics go to stderr. The console prints alerts and a final summary including per-rule counts. Exit 0 means normal completion or Ctrl+C. Exit 2 indicates a usage, configuration, file or capture failure.

Example partial overrides for a redundant gateway and a busy resolver, using documentation addresses only.

```yaml
arp:
  whitelist:
    "192.0.2.1": ["02:00:00:00:00:01", "02:00:00:00:00:02"]
dns:
  nxdomain_threshold: 40
```

## Architecture & Detection Logic

```text
PCAP / explicit receive-only interface
  -> Capture -> frame validation + PacketContext
  -> ARP / Scan / DNS / DHCP / Echo / Inventory detectors -> SecurityAlert
  -> JSONL output + console + counters
```

| ID | Protocol | Default trigger | Severity |
| --- | --- | --- | --- |
| NET-DHCP-001 | DHCPv4 | Server ID outside an explicit nonempty list | HIGH |
| NET-DHCP-002 | DHCPv4 | Missing, invalid or repeated server ID | MEDIUM |
| NET-ICMP-001 | ICMPv4 | Echo request threshold reached for a pair | MEDIUM |
| NET-ASSET-001 | ARP | Static IP and MAC disagree | HIGH |
| NET-ARP-001 | ARP | Learned sender IP changes MAC or a trusted IP claims an unlisted MAC | HIGH |
| NET-ARP-002 | ARP | 10 unsolicited or gratuitous replies from one sender MAC in 1 s | MEDIUM |
| NET-ARP-003 | Ethernet + ARP | Ethernet source differs from ARP sender MAC | HIGH |
| NET-SCAN-001 | TCP/UDP | One source reaches 15 distinct ports on one host in 10 s | MEDIUM |
| NET-SCAN-002 | TCP/UDP | One source reaches one port on 10 distinct hosts in 10 s | MEDIUM |
| NET-DNS-001 | DNS query | Any eligible label longer than 45 bytes | LOW |
| NET-DNS-002 | DNS query | Any eligible label above 3.8 Shannon bits/symbol | MEDIUM |
| NET-DNS-003 | DNS reply | 20 NXDOMAIN replies per resolver and confirmed client in 60 s; separate resolver-only group for unmatched replies | MEDIUM |
| NET-DNS-004 | DNS query | 12 distinct long, high-entropy first labels from one source under one suffix in 60 s | HIGH |

- ARP learns Ethernet/IPv4 sender bindings from requests and replies, ignoring probes from 0.0.0.0. A trusted IP is checked on first sight. Allowed failovers do not suppress independent mismatch or burst alerts. A reply is considered solicited when a reverse IP pair was requested in the preceding three seconds. Missing requests can cause false positives.
- Scan rules count initial TCP SYN without ACK/RST/FIN and observed UDP datagrams, separated by transport. Retransmissions refresh a target without adding to its distinct count. Busy DNS resolvers and management hosts can produce legitimate fan-out.
- `scan.trusted_sources` accepts individual IPv4/IPv6 addresses and aligned CIDRs for approved inventory and monitoring systems. Only scan counters are bypassed. Prefer individual addresses.
- DNS evaluates A, AAAA, TXT and NULL questions and normalizes case. `dns.trusted_domains` matches a domain and its subdomains on label boundaries. Use a specific CDN hostname or a privately controlled zone, not an entire shared provider. `dns.cloud_domains` accepts only direct 32/40-hex host IDs (A/AAAA). `dns.dnsbl_zones` recognizes reverse IPv4 or 32-hex names (A/TXT); expected negatives are excluded only for matched blocklist lookups. All lists default to empty.
- These exceptions suppress individual label alerts only; sustained anomalous sequences still count for NET-DNS-004. The suffix is everything after the first label, not a registered-domain lookup. Repeated identical labels do not advance the count. The signal suggests investigation, not proof of data transfer.
- NET-DNS-003 retains the resolver in `src_ip`. A `client_ip` is set only when a pending query matches the reversed addresses/ports, transport, transaction ID and questions within 10 seconds. A match is consumed on any response. Only the directly observed requester is identifiable, which may be a forwarder. Unmatched replies never receive a guessed client. At most 65,536 pending keyed fingerprints are retained; query names and payloads are not logged. IP and MAC addresses remain sensitive.
- Sliding windows use capture time in (now - window, now]. They emit on an upward crossing and rearm below the threshold. Ordered traces give the best results. The window clock never retreats. Late events inside a window are processed at its current clock. Older events are ignored by that window.
- Each window expires old entries as packets arrive and caps active observations at 131,072. Evictions indicate potential undercounting. ARP bindings and pending requests each retain at most 65,536 keys. Live visibility depends on the interface and mirror configuration.
- The parser skips detected malformed frames and counts them. A broken container or truncated record can prevent recovery of subsequent data. The tool does not reconstruct fragmented traffic, reassemble TCP streams, decrypt DNS, or correlate across sensors. See local retention above for JSONL rotation.

## Sample Output

Example from demo.pcap. Run-specific fields are omitted.

```json
{"timestamp": "2026-12-14T10:00:00.187Z", "rule_id": "NET-ARP-001", "rule_name": "ARP_SPOOFING_DETECTED", "severity": "HIGH", "src_ip": "192.0.2.1", "interface_or_file": "demo.pcap", "summary": "MAC address changed for 192.0.2.1 from 02:00:00:00:00:01 to 02:00:00:00:00:03", "previous_mac": "02:00:00:00:00:01", "observed_mac": "02:00:00:00:00:03"}
```

Example summary from the same run. Elapsed time varies.

```text
Packets: 62 | Errors: 0 | Alerts: 8 | Analysis: 0.020s | Window evictions: 0
NET-ARP-001: 1
NET-ARP-002: 1
NET-ARP-003: 1
NET-DNS-001: 1
NET-DNS-002: 1
NET-DNS-003: 1
NET-DNS-004: 0
NET-SCAN-001: 1
NET-SCAN-002: 1
NET-DHCP-001: 0
NET-DHCP-002: 0
NET-ICMP-001: 0
NET-ASSET-001: 0
```

Severity values are LOW, MEDIUM, HIGH and CRITICAL. No default rule asserts CRITICAL from a heuristic alone. UTC timestamps reflect packet time. For file input only the basename is logged.

## Testing

Event-only tests without Scapy: `python -m pytest -q tests/test_offline_rules.py tests/test_offline_reports.py tests/test_rev2_events.py`. The demo integration test blocks socket calls and Scapy imports. The full packet suite below also requires Scapy.

```sh
python -m pytest -q
python -m ruff check netguard tests samples
python -m ruff format --check netguard tests samples
```

Tests generate their own PCAPs in temporary directories, block live Scapy listeners and simulate permission denial and interruption. A separate process checks offline generation and analysis with audited socket operations blocked. These checks cover the synthetic workflow. A physical NIC, OS capture privileges and sustained live throughput require separate authorized validation.
