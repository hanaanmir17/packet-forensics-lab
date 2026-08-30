import socket
import struct
import time
from pathlib import Path


def ipv4(address: str) -> bytes:
    return socket.inet_aton(address)


def packet(src: str, dst: str, src_port: int, dst_port: int) -> bytes:
    ethernet = b"\x00\x11\x22\x33\x44\x55" + b"\x66\x77\x88\x99\xaa\xbb" + struct.pack("!H", 0x0800)
    tcp = struct.pack("!HHIIHHHH", src_port, dst_port, 0, 0, 5 << 12, 0, 0, 0)
    total_length = 20 + len(tcp)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total_length, 1, 0, 64, 6, 0, ipv4(src), ipv4(dst)
    )
    return ethernet + ip_header + tcp


def main() -> None:
    frames = [
        packet("10.0.0.10", "10.0.0.20", 51500, 443),
        packet("10.0.0.20", "10.0.0.10", 443, 51500),
        packet("10.0.0.10", "10.0.0.30", 51501, 8443),
    ]
    out = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    now = int(time.time())
    for i, frame in enumerate(frames):
        out += struct.pack("<IIII", now + i, 0, len(frame), len(frame))
        out += frame
    path = Path("demo.pcap")
    path.write_bytes(out)
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
