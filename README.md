# NetGuard-ARP-Detector · v1.0.0

## Overview & Problem Statement

NetGuard is a passive command-line monitor for SOC triage. It reads a capture file or receives frames from one explicitly selected interface. It reports changes in ARP claims, transport fan-out, unusual DNS labels and bursts of negative DNS responses. Each observation is a lead to investigate. It does not establish intent or prove a compromise.

Start with the built-in synthetic event replay. It uses no sockets, capture files, capture driver or elevated permissions. The tool has no transmitter, active verification, remote reporting, background service or startup task.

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
  -> ARP / Scan / DNS detectors -> SecurityAlert
  -> JSONL output + console + counters
```

| ID | Protocol | Default trigger | Severity |
| --- | --- | --- | --- |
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
- The parser skips detected malformed frames and counts them. A broken container or truncated record can prevent recovery of subsequent data. The tool does not reconstruct fragmented traffic, reassemble TCP streams, decrypt DNS, or correlate across sensors. Monitor output size and manage log rotation externally.

## Sample Output

First record from demo.pcap, shown on one line as stored.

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
```

Severity values are LOW, MEDIUM, HIGH and CRITICAL. No default rule asserts CRITICAL from a heuristic alone. UTC timestamps reflect packet time. For file input only the basename is logged.

## Testing

Event-only tests without Scapy: `python -m pytest -q tests/test_offline_rules.py tests/test_offline_reports.py`. The demo integration test blocks socket calls and Scapy imports. The full packet suite below also requires Scapy.

```sh
python -m pytest -q
python -m ruff check .
python -m ruff format --check .
```

Tests generate their own PCAPs in temporary directories, block live Scapy listeners and simulate permission denial and interruption. A separate process checks offline generation and analysis with audited socket operations blocked. These checks cover the synthetic workflow. A physical NIC, OS capture privileges and sustained live throughput require separate authorized validation.
