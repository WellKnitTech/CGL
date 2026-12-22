"""Reprocess freshness and canonical failure status invariants for the mill (stdlib only)."""
import importlib.util
import json
import shutil
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("mill", Path(__file__).with_name("ftp_5_0.py"))
assert spec is not None and spec.loader is not None
mill = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mill)


def write_zip(path: Path, files: dict[str, str]) -> None:
    with zipfile.ZipFile(path, "w") as z:
        for name, content in files.items():
            z.writestr(name, content)


def make_uac_zip(path: Path, history: str) -> None:
    write_zip(path, {"home/cbravo/.bash_history": history, "uac.log": "os: linux\nhostname: demo\n"})


class ReprocessFreshness(unittest.TestCase):
    def test_force_reprocess_refreshes_same_stem_uac_zip(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, unzip, out = root / "source", root / "extract", root / "out"
            source.mkdir()
            zipped = source / "uac-demo.zip"
            make_uac_zip(zipped, "whoami\nsudo -l\n")
            mill.process_one(zipped, unzip, out)
            self.assertIn("whoami", (out / "uac-demo" / "shell_history.csv").read_text())

            # Same stem, new source evidence — must not present the old CSV as current.
            make_uac_zip(zipped, "NEW-SOURCE-CONTENT\n")
            report = mill.process_one(zipped, unzip, out, force_reprocess=True)

            self.assertEqual(report["status"], "ok")
            self.assertEqual(report["history_rows"], 1)
            self.assertIn("NEW-SOURCE-CONTENT", (unzip / "uac-demo" / "home" / "cbravo" / ".bash_history").read_text())
            self.assertIn("NEW-SOURCE-CONTENT", (out / "uac-demo" / "shell_history.csv").read_text())
            self.assertNotIn("whoami", (out / "uac-demo" / "shell_history.csv").read_text())
            prior = sorted(p for p in out.iterdir() if p.name.startswith("uac-demo.pre-"))
            self.assertEqual(len(prior), 1, "expected one timestamped output archive before overwrite")
            self.assertIn("whoami", (prior[0] / "shell_history.csv").read_text())

    def test_reprocess_without_force_keeps_existing_extract(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, unzip, out = root / "source", root / "extract", root / "out"
            source.mkdir()
            zipped = source / "uac-demo.zip"
            make_uac_zip(zipped, "whoami\n")
            mill.process_one(zipped, unzip, out)
            make_uac_zip(zipped, "NEW-SOURCE-CONTENT\n")
            mill.process_one(zipped, unzip, out)
            # Resume semantics: an existing extract is reused, no archive is taken.
            self.assertIn("whoami", (unzip / "uac-demo" / "home" / "cbravo" / ".bash_history").read_text())
            self.assertFalse(any(p.name.startswith("uac-demo.pre-") for p in out.iterdir()))

    def test_force_reprocess_archives_output_when_extract_missing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, unzip, out = root / "source", root / "extract", root / "out"
            source.mkdir()
            zipped = source / "uac-demo.zip"
            make_uac_zip(zipped, "whoami\n")
            mill.process_one(zipped, unzip, out)
            shutil.rmtree(unzip / "uac-demo")  # analyst removed the extract to force a refresh
            make_uac_zip(zipped, "NEW-SOURCE-CONTENT\n")
            mill.process_one(zipped, unzip, out, force_reprocess=True)
            self.assertIn("NEW-SOURCE-CONTENT", (out / "uac-demo" / "shell_history.csv").read_text())
            prior = [p for p in out.iterdir() if p.name.startswith("uac-demo.pre-")]
            self.assertEqual(len(prior), 1, "prior output must still be archived before overwrite")
            self.assertIn("whoami", (prior[0] / "shell_history.csv").read_text())

    def test_force_reprocess_leaves_velo_extract_to_windows_mill(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, unzip, out = root / "source", root / "extract", root / "out"
            source.mkdir()
            zipped = source / "sample.zip"
            write_zip(zipped, {"Results/events.json": "[]", "collection.json": '{"hostname": "WKSTN-1"}'})
            mill.process_one(zipped, unzip, out)
            self.assertTrue((unzip / "sample").is_dir())
            write_zip(zipped, {"Results/events.json": "[1]", "collection.json": '{"hostname": "WKSTN-1"}'})
            report = mill.process_one(zipped, unzip, out, force_reprocess=True)
            # v4.9 owns velo force semantics (rmtree + re-extract inside ftp_windows);
            # the pre-extract must survive for the Windows pipeline.
            self.assertEqual(report["kind"], "velo_windows")
            self.assertEqual(report["windows"], "queued")
            self.assertTrue((unzip / "sample").is_dir())
            self.assertFalse(any(p.name.startswith("sample.pre-") for p in out.iterdir()))


class FailureStatus(unittest.TestCase):
    def test_corrupt_zip_is_failed_and_sweep_continues(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, unzip, out = root / "source", root / "extract", root / "out"
            source.mkdir()
            (source / "bad.zip").write_bytes(b"PK\x03\x04 not really a zip")
            make_uac_zip(source / "uac-good.zip", "whoami\n")
            args = ["ftp_5_0.py", "--source", str(source), "--unzip", str(unzip),
                    "--out", str(out), "--db", str(root / "case.db")]
            with patch.object(sys, "argv", args):
                self.assertEqual(mill.main(), 1)
            bad = json.loads((out / "bad" / ".COMPLETE").read_text())
            self.assertEqual(bad["status"], "failed")
            self.assertEqual(bad["stage"], "extract")
            good = json.loads((out / "uac-good" / ".COMPLETE").read_text())
            self.assertEqual(good["status"], "ok")
            self.assertIn("whoami", (out / "uac-good" / "shell_history.csv").read_text())
            index = json.loads((out / "case_index.json").read_text())
            by_name = {s["collection"]: s["status"] for s in index}
            self.assertEqual(by_name["bad"], "failed")
            self.assertEqual(by_name["uac-good"], "ok")


class HistoryMerge(unittest.TestCase):
    def test_second_sweep_keeps_first_collection(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def sweep(name, hist):
                src = root / name; src.mkdir()
                make_uac_zip(src / f"{name}.zip", hist)
                args = ["ftp_5_0.py", "--source", str(src), "--unzip", str(root/"extract"),
                        "--out", str(root/"out"), "--db", str(root/"case.db")]
                with patch.object(sys, "argv", args):
                    self.assertEqual(mill.main(), 0)
            sweep("one", "whoami\n"); sweep("two", "id\n")
            idx = json.loads((root/"out"/"case_index.json").read_text())
            self.assertEqual({r["collection"] for r in idx}, {"one", "two"})
            self.assertEqual(len(idx), 2)
            conn = sqlite3.connect(root/"case.db")
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM collections").fetchone()[0], 2)
            self.assertGreater(conn.execute("SELECT COUNT(*) FROM fleet_users").fetchone()[0], 0)
            conn.close()

if __name__ == "__main__":
    unittest.main()
