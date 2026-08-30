# Packet Forensics Lab

Packet Forensics Lab is a defensive PCAP workbench focused on teaching what actually happened on the wire.

It reads classic PCAP files directly, extracts Ethernet/IPv4/TCP/UDP metadata, groups flows, highlights unusual ports and produces a concise investigation summary without sending traffic anywhere.

## What it does

- Parses classic little-endian PCAP files with Python's standard library
- Extracts IPv4 source/destination addresses and TCP/UDP ports
- Builds bidirectional flow summaries
- Counts protocols and top talkers
- Flags rare or unexpected destination ports for review
- Never transmits packets or scans a network

## Run

```bash
python pcap_lab.py capture.pcap
```

Add `--json` for machine-readable output:

```bash
python pcap_lab.py capture.pcap --json
```

## Architecture

```mermaid
graph LR
  PCAP --> Reader
  Reader --> Ethernet
  Ethernet --> IPv4
  IPv4 --> TCP
  IPv4 --> UDP
  TCP --> Flows
  UDP --> Flows
  Flows --> Report
```

## Limitations

This first version intentionally supports classic PCAP rather than PCAPNG and focuses on packet metadata, not payload reconstruction. That keeps the parser small enough to understand and audit.

## Scope

Analyze packet captures only when you have permission to inspect the traffic. The tool is passive and does not perform exploitation.

## Author

Hanaan Mir — `hanaanmir17`
