from __future__ import annotations

import argparse
import json
import socket
import struct
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, List, Tuple


COMMON_PORTS = {22, 53, 80, 123, 443, 445, 3389}


def ip(raw: bytes) -> str:
    return socket.inet_ntoa(raw)


def read_pcap(path: str):
    data = Path(path).read_bytes()
    if len(data) < 24:
        raise ValueError("file is too small to be a PCAP")

    magic = data[:4]
    if magic == b"\xd4\xc3\xb2\xa1":
        endian = "<"
    elif magic == b"\xa1\xb2\xc3\xd4":
        endian = ">"
    else:
        raise ValueError("unsupported capture format; expected classic PCAP")

    offset = 24
    while offset + 16 <= len(data):
        ts_sec, ts_usec, incl_len, _orig_len = struct.unpack_from(endian + "IIII", data, offset)
        offset += 16
        frame = data[offset:offset + incl_len]
        offset += incl_len
        if len(frame) != incl_len:
            break
        yield ts_sec + ts_usec / 1_000_000, frame


def parse_frame(frame: bytes):
    if len(frame) < 34:
        return None
    ethertype = struct.unpack("!H", frame[12:14])[0]
    if ethertype != 0x0800:
        return None

    ipv4 = frame[14:]
    version_ihl = ipv4[0]
    version = version_ihl >> 4
    ihl = (version_ihl & 0x0F) * 4
    if version != 4 or len(ipv4) < ihl:
        return None

    protocol = ipv4[9]
    src = ip(ipv4[12:16])
    dst = ip(ipv4[16:20])
    transport = ipv4[ihl:]

    if protocol == 6 and len(transport) >= 4:
        src_port, dst_port = struct.unpack("!HH", transport[:4])
        proto_name = "TCP"
    elif protocol == 17 and len(transport) >= 4:
        src_port, dst_port = struct.unpack("!HH", transport[:4])
        proto_name = "UDP"
    else:
        src_port = dst_port = 0
        proto_name = {1: "ICMP"}.get(protocol, f"IP-{protocol}")

    return {
        "src": src,
        "dst": dst,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": proto_name,
        "bytes": len(frame),
    }


def flow_key(packet: dict) -> Tuple:
    left = (packet["src"], packet["src_port"])
    right = (packet["dst"], packet["dst_port"])
    a, b = sorted((left, right))
    return packet["protocol"], a, b


def service_port(packet: dict) -> int:
    """Guess which side of a flow is the service, from its first packet.

    The first packet normally goes to the service. If the capture starts
    mid-conversation, a well-known source port shows it is really a reply.
    """
    if packet["src_port"] in COMMON_PORTS and packet["dst_port"] not in COMMON_PORTS:
        return packet["src_port"]
    return packet["dst_port"]


def analyze(path: str) -> dict:
    protocols = Counter()
    talkers = Counter()
    destination_ports = Counter()
    flow_services: Dict[Tuple, int] = {}
    flows: Dict[Tuple, dict] = defaultdict(lambda: {"packets": 0, "bytes": 0})
    total = 0

    for _timestamp, frame in read_pcap(path):
        packet = parse_frame(frame)
        if not packet:
            continue
        total += 1
        protocols[packet["protocol"]] += 1
        talkers[packet["src"]] += 1
        key = flow_key(packet)
        service = flow_services.setdefault(key, service_port(packet))
        # Replies go to a temporary client port, which says nothing unusual.
        if packet["dst_port"] and packet["dst_port"] == service:
            destination_ports[service] += 1
        flows[key]["packets"] += 1
        flows[key]["bytes"] += packet["bytes"]

    unusual = [
        {"port": port, "packets": count}
        for port, count in destination_ports.items()
        if port not in COMMON_PORTS and count <= 5
    ]

    flow_rows: List[dict] = []
    for (proto, left, right), stats in sorted(flows.items(), key=lambda item: item[1]["bytes"], reverse=True)[:20]:
        flow_rows.append({
            "protocol": proto,
            "endpoint_a": f"{left[0]}:{left[1]}",
            "endpoint_b": f"{right[0]}:{right[1]}",
            **stats,
        })

    return {
        "parsed_packets": total,
        "protocols": dict(protocols),
        "top_talkers": talkers.most_common(10),
        "unusual_destination_ports": sorted(unusual, key=lambda row: row["port"]),
        "top_flows": flow_rows,
    }


def print_report(report: dict) -> None:
    print("\n=== Packet Forensics Lab ===")
    print("Parsed packets:", report["parsed_packets"])
    print("Protocols:", report["protocols"])
    print("Top talkers:")
    for address, packets in report["top_talkers"]:
        print(f"  {address:<15} {packets} packets")
    print("Unusual destination ports:")
    if not report["unusual_destination_ports"]:
        print("  none in current heuristic")
    for row in report["unusual_destination_ports"]:
        print(f"  {row['port']}: {row['packets']} packet(s)")


def main() -> None:
    parser = argparse.ArgumentParser(description="Passive classic-PCAP metadata analyzer.")
    parser.add_argument("pcap")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    report = analyze(args.pcap)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)


if __name__ == "__main__":
    main()
