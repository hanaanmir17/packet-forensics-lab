import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]

from make_demo_pcap import packet
from pcap_lab import analyze

CLIENT, SERVER = "10.0.0.10", "10.0.0.20"


def report_for(*frames):
    data = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, frame in enumerate(frames):
        data += struct.pack("<IIII", i, 0, len(frame), len(frame)) + frame
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "test.pcap"
        path.write_bytes(data)
        return analyze(str(path))


class UnusualPortTests(unittest.TestCase):
    def test_reply_to_a_client_port_is_not_unusual(self):
        report = report_for(packet(CLIENT, SERVER, 51500, 443), packet(SERVER, CLIENT, 443, 51500))
        self.assertEqual(report["unusual_destination_ports"], [])
        self.assertEqual(report["top_flows"][0]["packets"], 2)

    def test_capture_that_starts_with_a_reply(self):
        report = report_for(packet(SERVER, CLIENT, 443, 51500), packet(CLIENT, SERVER, 51500, 443))
        self.assertEqual(report["unusual_destination_ports"], [])

    def test_unusual_service_is_reported_without_its_replies(self):
        report = report_for(packet(CLIENT, SERVER, 51501, 8443), packet(SERVER, CLIENT, 8443, 51501))
        self.assertEqual(report["unusual_destination_ports"], [{"port": 8443, "packets": 1}])


if __name__ == "__main__":
    unittest.main()
