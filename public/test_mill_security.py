"""Security invariants for the unattended mill (stdlib only)."""
import importlib.util
import json
import logging
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("mill", Path(__file__).with_name("ftp_5_0.py"))
assert spec is not None and spec.loader is not None
mill = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mill)


class MillSecurity(unittest.TestCase):
    def test_collection_names_rejected_before_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("CON.zip", "NUL.txt.zip", "trailing .zip", "a:b.zip", "bad?.zip", " .zip"):
                item = root / name
                item.write_bytes(b"not a zip")
                with self.subTest(name=name), self.assertRaises(ValueError):
                    mill.process_one(item, root / "extract", root / "out")
            self.assertFalse((root / "out").exists())

    def test_archive_traversal_fails_without_writing_outside_destination(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "sample.zip"
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr("../outside.txt", "escape")
            self.assertFalse(mill.extract_archive(archive, root / "extract"))
            self.assertFalse((root / "outside.txt").exists())

    def test_duplicate_stems_fail_closed_before_processing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("sample.zip", "sample.tar"):
                (root / name).touch()
            with self.assertRaises(ValueError):
                mill.validate_collection_keys(mill.discover(root))

    def test_failed_marker_is_not_complete_for_windows_resume(self):
        spec = importlib.util.spec_from_file_location("windows", Path(__file__).with_name("ftp_windows.py"))
        assert spec is not None and spec.loader is not None
        windows = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(windows)
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / ".COMPLETE"
            marker.write_text('{"status":"failed"}', encoding="utf-8")
            self.assertFalse(windows.has_stage_complete(marker))
            marker.write_text('{"status":"extract_failed"}', encoding="utf-8")
            self.assertFalse(windows.has_stage_complete(marker))

    def test_symlink_output_collection_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = root / "outside"
            outside.mkdir()
            (root / "out").mkdir()
            (root / "out" / "case").symlink_to(outside, target_is_directory=True)
            (root / "case.zip").touch()
            with self.assertRaises(ValueError):
                mill.process_one(root / "case.zip", root / "extract", root / "out")

    def test_failed_extraction_is_removed_for_retry(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "case.zip"
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr("safe.txt", "ok")
                z.writestr("../escape.txt", "no")
            self.assertFalse(mill.extract_archive(archive, root / "extract"))
            self.assertFalse((root / "extract").exists())

    def test_lock_is_exclusive_and_reusable(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first = mill.acquire_lock(root)
            try:
                self.assertIsNone(mill.acquire_lock(root))
            finally:
                first.close()
            second = mill.acquire_lock(root)
            self.assertIsNotNone(second)
            second.close()

    def test_windows_failure_remains_failed_in_final_marker(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            incoming = root / "incoming"
            incoming.mkdir()
            with zipfile.ZipFile(incoming / "sample.zip", "w") as z:
                z.writestr("Results/events.json", "[]")
            args = ["ftp_5_0.py", "--source", str(incoming), "--unzip", str(root / "extract"),
                    "--out", str(root / "out"), "--db", str(root / "case.db")]
            from types import SimpleNamespace
            fake = SimpleNamespace(run_velo_windows=lambda *a: {"collections": {"sample": {"recmd": "failed"}},
                                                                "errors": [{"collection": "sample", "stage": "recmd"}]})
            with patch("sys.argv", args), patch.object(mill, "load_windows", return_value=fake):
                self.assertEqual(mill.main(), 1)
            marker = json.loads((root / "out" / "sample" / ".COMPLETE").read_text())
            self.assertEqual(marker["status"], "failed")
            self.assertEqual(marker["windows_stages"]["recmd"], "failed")

    def test_archive_sha256_and_digest(self):
        import hashlib as _h
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with zipfile.ZipFile(root / "case.zip", "w") as z:
                z.writestr("home/alice/.bash_history", "id\n")
                z.writestr("uac.log", "os: linux\nhostname: h1\n")
            report = mill.process_one(root / "case.zip", root / "extract", root / "out")
            self.assertEqual(report["archive_sha256"], _h.sha256((root / "case.zip").read_bytes()).hexdigest())
            self.assertEqual(report["digest"]["files"], 2)
            self.assertEqual(len(report["digest"]["sha256"]), 64)

    def test_report_does_not_embed_exception_path(self):
        report = mill.failed_report(Path("case.zip"), OSError("private absolute path"))
        self.assertNotIn("private absolute path", json.dumps(report))

    def test_repeated_main_does_not_accumulate_handlers(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            args = ["ftp_5_0.py", "--source", str(root / "incoming"), "--unzip", str(root / "extract"),
                    "--out", str(root / "out"), "--db", str(root / "case.db")]
            original = tuple(logging.getLogger().handlers)
            with patch("sys.argv", args):
                self.assertEqual(mill.main(), 0)
                self.assertEqual(mill.main(), 0)
            self.assertEqual(tuple(logging.getLogger().handlers), original)


if __name__ == "__main__":
    unittest.main()
