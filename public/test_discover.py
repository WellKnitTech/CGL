"""Loose-file discovery (0.4) and queued-marker path (0.5)."""
import gzip
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("mill", Path(__file__).with_name("ftp_5_0.py"))
assert spec is not None and spec.loader is not None
mill = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mill)


def write(path: Path, data: bytes) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


class DiscoverLoose(unittest.TestCase):
    def test_loose_e01_accepted_stray_json_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            write(src / "host1.E01", b"EVF\x09\x0d\x0a\xff\x00" + b"\x00" * 32)
            write(src / "notes.json", b'{"hello": "world"}\n')
            write(src / "random.csv", b"a,b\n1,2\n")
            write(src / "host2.raw", b"\x00" * 64)
            names = sorted(p.name for p in mill.discover(src))
            self.assertEqual(names, ["host1.E01", "host2.raw"])

    def test_cloud_shape_json_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            write(src / "aws-log.json", b'{"Records": [{"EventID": "1"}]}\n')
            with gzip.open(src / "gcp-log.json.gz", "wb") as f:
                f.write(b'{"protoPayload": {}}\n')
            names = sorted(p.name for p in mill.discover(src))
            self.assertEqual(names, ["aws-log.json", "gcp-log.json.gz"])

    def test_duplicate_raw_stems_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"
            write(src / "host.raw", b"\x00" * 8)
            write(src / "host.e01", b"EVF\x09\x0d\x0a\xff\x00")
            with self.assertRaises(ValueError):
                mill.validate_collection_keys(mill.discover(src))

    def test_single_loose_file_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = write(Path(tmp) / "host.mem", b"\x00" * 16)
            self.assertEqual(mill.discover(p), [p])
            stray = write(Path(tmp) / "notes.json", b"{}\n")
            self.assertEqual(mill.discover(stray), [])


class QueuedPath(unittest.TestCase):
    def test_raw_queues_without_extraction(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src, unzip, out = root / "src", root / "extract", root / "out"
            raw = write(src / "host1.raw", b"\x00" * 128)
            report = mill.process_one(raw, unzip, out)
            self.assertEqual(report["status"], "queued")
            self.assertEqual(report["kind"], "disk_image")
            self.assertEqual(report["plan"]["linux"], "queued")
            self.assertIn("image_probe_required", report["flags"])
            self.assertEqual(report["archive_sha256"], mill.sha256_file(raw))
            marker = json.loads((out / "host1" / ".COMPLETE").read_text())
            self.assertEqual(marker["status"], "queued")
            handoff = json.loads((out / "host1.COMPLETE").read_text())
            self.assertEqual(handoff["plan"]["linux"], "queued")
            # Zero unzip output: no extract tree at all.
            self.assertFalse((unzip / "host1").exists())
            self.assertFalse(unzip.exists() and any(unzip.iterdir()))

    def test_memory_image_queues(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mem = write(root / "src" / "vm.mem", b"\x00" * 16)
            report = mill.process_one(mem, root / "extract", root / "out")
            self.assertEqual(report["kind"], "memory_image")
            self.assertEqual(report["plan"]["linux"], "queued")

    def test_second_sweep_does_not_requeue_after_linux_done(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src, unzip, out = root / "src", root / "extract", root / "out"
            raw = write(src / "host1.raw", b"\x00" * 64)
            first = mill.process_one(raw, unzip, out)
            self.assertEqual(first["status"], "queued")
            # Linux worker finishes: writes <collection>.linux.COMPLETE.
            linux_report = {"collection": "host1", "kind": "disk_image",
                            "status": "ok", "stages": {"image_probe": "success"},
                            "tool_versions": {}, "row_counts": {}, "flags": []}
            (out / "host1.linux.COMPLETE").write_text(json.dumps(linux_report))
            second = mill.process_one(raw, unzip, out)
            self.assertEqual(second["status"], "ok")
            self.assertEqual(second["stages"], {"image_probe": "success"})
            # Queued marker untouched, no re-queue.
            self.assertEqual(json.loads((out / "host1" / ".COMPLETE").read_text())["status"], "queued")
            # Force reprocess bypasses the guard.
            self.assertEqual(mill.process_one(raw, unzip, out, force_reprocess=True)["status"], "queued")


if __name__ == "__main__":
    unittest.main()
