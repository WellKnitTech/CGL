"""network_pcap: Windows-mill queue (hash in place) + Linux pcap_summary walk."""
import csv
import hashlib
import importlib.util
import json
import struct
import tempfile
import unittest
import unittest.mock
from pathlib import Path

def _load(name, fname):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(fname))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

mill = _load("mill", "ftp_5_0.py")
linux = _load("ftp_linux", "ftp_linux.py")


def make_pcap(magic=b"\xd4\xc3\xb2\xa1", packets=((4,), (6,))):
    fmt = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
    out = magic + struct.pack(fmt + "HHIIII", 2, 4, 0, 0, 65535, 1)
    for (n,) in packets:
        out += struct.pack(fmt + "IIII", 1700000000, 123, n, n) + b"\x00" * n
    return out


def _block(fmt, btype, body):
    total = 12 + len(body)
    total += (-total) % 4
    return struct.pack(fmt + "II", btype, total) + body + b"\x00" * (total - 12 - len(body)) + struct.pack(fmt + "I", total)


def make_pcapng():
    # Section 1 (LE): SHB + IDB(linktype 1) + EPB(5 bytes)
    shb = _block("<", 0x0A0D0D0A, b"\x1a\x2b\x3c\x4d" + struct.pack("<HHq", 1, 0, 0))
    idb = _block("<", 0x00000001, struct.pack("<HHI", 1, 0, 65535))
    epb = _block("<", 0x00000006, struct.pack("<IIIII", 0, 1700000000, 123, 5, 5) + b"\x01\x02\x03\x04\x05")
    # Section 2 (BE): SHB + IDB(linktype 147) + EPB(3 bytes)
    shb2 = _block(">", 0x0A0D0D0A, b"\x4d\x3c\x2b\x1a" + struct.pack(">HHq", 1, 0, 0))
    idb2 = _block(">", 0x00000001, struct.pack(">HHI", 147, 0, 65535))
    epb2 = _block(">", 0x00000006, struct.pack(">IIIII", 0, 1700000000, 123, 3, 3) + b"\x01\x02\x03")
    return shb + idb + epb + shb2 + idb2 + epb2


class WindowsMillQueue(unittest.TestCase):
    def test_magic_any_extension(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "capture.bin"
            p.write_bytes(make_pcap())
            self.assertEqual(mill.classify_loose_file(p), ("network_pcap", []))

    def test_ext_only_flagged(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "capture.pcap"
            p.write_bytes(b"\x00" * 32)
            self.assertEqual(mill.classify_loose_file(p), ("network_pcap", ["pcap_probe_required"]))

    def test_plan_queues_pcap_summary_only(self):
        plan = mill.plan_stages("network_pcap")
        self.assertEqual(plan["pcap_summary"], "queued")
        self.assertEqual(plan["linux"], "skip")
        for stage in ("flow_parse", "zeek_parse", "email_parse", "browser_sqlite"):
            self.assertEqual(plan[stage], "skip")

    def test_process_one_loose_hashes_in_place_no_extract(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "capture.pcap"
            src.write_bytes(make_pcap())
            before = hashlib.sha256(src.read_bytes()).hexdigest()
            report = mill.process_one(src, Path(tmp) / "unzip", Path(tmp) / "out")
            self.assertEqual(report["kind"], "network_pcap")
            self.assertEqual(report["status"], "queued")
            self.assertEqual(report["plan"]["pcap_summary"], "queued")
            self.assertEqual(report["digest"]["sha256"], before)
            self.assertFalse((Path(tmp) / "unzip" / "capture").exists())


class PcapWalk(unittest.TestCase):
    def test_le_micro(self):
        info = linux._walk_pcap(make_pcap())
        self.assertEqual((info["endianness"], info["timestamp_resolution"]), ("little", "microsecond"))
        self.assertEqual((info["packet_count"], info["total_bytes"], info["linktype"]), (2, 10, "1"))
        self.assertEqual(info["flags"], [])

    def test_be_nano(self):
        info = linux._walk_pcap(make_pcap(magic=b"\xa1\xb2\x3c\x4d", packets=((2,),)))
        self.assertEqual((info["endianness"], info["timestamp_resolution"]), ("big", "nanosecond"))
        self.assertEqual(info["packet_count"], 1)

    def test_truncated_header(self):
        info = linux._walk_pcap(b"\xd4\xc3\xb2\xa1\x02\x00")
        self.assertEqual(info["flags"], ["truncated_header"])

    def test_truncated_packet(self):
        data = make_pcap(packets=((4,),)) + struct.pack("<IIII", 1, 2, 99, 99) + b"\x00" * 2
        info = linux._walk_pcap(data)
        self.assertEqual(info["packet_count"], 1)
        self.assertIn("truncated_packet", info["flags"])

    def test_pcapng_multi_section(self):
        info = linux._walk_pcapng(make_pcapng())
        self.assertEqual(info["section_count"], "2")
        self.assertEqual(info["interface_count"], "2")
        self.assertEqual(info["packet_count"], 2)
        self.assertEqual(info["total_bytes"], 8)
        self.assertEqual(info["flags"], [])

    def test_pcapng_bad_bom(self):
        info = linux._walk_pcapng(b"\x0a\x0d\x0d\x0a" + struct.pack("<I", 28) + b"\x11\x22\x33\x44" + b"\x00" * 12)
        self.assertIn("corrupt_section_header", info["flags"])


class PcapSummaryStage(unittest.TestCase):
    def test_tool_missing_still_emits_csv(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "capture.pcap"
            src.write_bytes(make_pcap())
            out = Path(tmp) / "out"
            with unittest.mock.patch.object(linux.shutil, "which", return_value=None):
                status, _info, flags = linux.pcap_summary(src, out / "capture", "capture", {})
            self.assertEqual(status, "success")
            self.assertIn("tool_missing", flags)
            rows = list(csv.DictReader(open(out / "capture" / "pcap_summary.csv")))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["packet_count"], "2")
            self.assertEqual(rows[0]["sha256"], hashlib.sha256(src.read_bytes()).hexdigest())

    def test_missing_source_emits_header_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            status, _info, flags = linux.pcap_summary(Path(tmp) / "nope.pcap", out / "nope", "nope", {})
            self.assertEqual(status, "failed")
            self.assertIn("source_missing", flags)
            with open(out / "nope" / "pcap_summary.csv", encoding="utf-8-sig") as fh:
                self.assertEqual(fh.readline().strip(), ",".join(linux.PCAP_SUMMARY_HEADERS))

    def test_process_pcap_queued_and_marker(self):
        with tempfile.TemporaryDirectory() as tmp:
            src_root = Path(tmp) / "src"
            src_root.mkdir()
            (src_root / "capture.pcap").write_bytes(make_pcap())
            report = {"script_version": "5.0.0", "collection": "capture", "status": "queued",
                      "kind": "network_pcap", "archive": "capture.pcap",
                      "source": str(src_root / "capture.pcap"),
                      "plan": {"pcap_summary": "queued", "linux": "skip"}, "flags": []}
            self.assertTrue(linux._is_queued(report))
            with unittest.mock.patch.object(linux.shutil, "which", return_value=None):
                marker = linux.process_pcap(report, src_root, Path(tmp) / "out")
            self.assertEqual(marker["stages"], {"pcap_summary": "success"})
            self.assertTrue((Path(tmp) / "out" / "capture.linux.COMPLETE").is_file())


if __name__ == "__main__":
    unittest.main()
