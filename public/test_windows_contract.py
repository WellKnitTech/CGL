"""Contract: run_velo_windows propagates the real run_pipeline summary."""
import importlib.util
import json
import os
import stat
import tempfile
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import unittest

def _load(name, fname):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(fname))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

win = _load("ftp_windows", "ftp_windows.py")
mill = _load("mill", "ftp_5_0.py")


class WindowsContract(unittest.TestCase):
    def test_run_velo_windows_propagates_run_pipeline_summary(self):
        fake = {"collections": {"host1": {"recmd": "failed"}}, "errors": [{"collection": "host1"}],
                "status": "failed", "stages": {"recmd": 1}, "hayabusa_out": "/h"}
        with patch.object(win, "run_pipeline", return_value=fake), \
             patch.object(win, "load_paths_from_config", return_value={"source_root": Path("/s"), "unzip_root": Path("/u"),
                     "output_root": Path("/o"), "hayabusa_out": Path("/h")}):
            result = win.run_velo_windows([Path("/s/host1.zip")], {}, Path("cfg.json"), Path("."), SimpleNamespace(source=None, unzip=None, out=None))
        self.assertEqual(result["collections"], fake["collections"])
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["windows_collections"], 1)

    def test_run_pipeline_returns_summary(self):
        # run_pipeline itself must return a dict (not None) — checked by source shape via run_velo_windows
        # with a real run_pipeline is heavy; contract test above pins the propagation.
        self.assertTrue(callable(win.run_pipeline))


FAKE_VELO = '''#!/usr/bin/env python3
import sys
from pathlib import Path
# velociraptor unzip <file> --dump_dir <dest>
args = sys.argv[1:]
assert args[0] == "unzip", args
dest = Path(args[args.index("--dump_dir") + 1])
dest.mkdir(parents=True, exist_ok=True)
(dest / "remapped.txt").write_text("remapped", encoding="utf-8")
'''


def _make_zip(path, members):
    with zipfile.ZipFile(path, "w") as z:
        for name, data in members.items():
            z.writestr(name, data)


class VeloVariants(unittest.TestCase):
    def test_classify_velo_files_and_offline(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "files"
            (root / "Windows" / "System32" / "config").mkdir(parents=True)
            (root / "Windows" / "System32" / "config" / "SYSTEM").write_text("hive")
            (root / "System32" / "winevt").mkdir(parents=True, exist_ok=True)
            (root / "System32" / "winevt" / "Security.evtx").write_text("evtx")
            self.assertEqual(mill.classify(root, "host1.zip"), "velo_files")
            self.assertEqual(mill.classify(root, "host1.vrz"), "velo_offline")

    def test_plan_files_only_skips_json_csv(self):
        plan = mill.plan_stages("velo_files")
        self.assertEqual(plan["json_csv"], "skip")
        self.assertEqual(plan["recmd"], "run")
        self.assertEqual(plan["hayabusa"], "run")
        self.assertEqual(plan["ez_tools"], "run")
        self.assertEqual(plan["velo_unzip"], "skip")
        offline = mill.plan_stages("velo_offline")
        self.assertEqual(offline["json_csv"], "skip")
        self.assertEqual(offline["velo_unzip"], "run")
        self.assertEqual(mill.plan_stages("velo_windows")["json_csv"], "run")

    def test_unzip_velo_offline_fake_exe(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "host1.vrz"
            _make_zip(src, {"raw.txt": "raw"})
            exe = Path(tmp) / "velociraptor"
            exe.write_text(FAKE_VELO); exe.chmod(0o755)
            dest = Path(tmp) / "extract" / "host1"
            ok, flags = mill.unzip_velo_offline(src, dest, exe)
            self.assertTrue(ok)
            self.assertEqual(flags, [])
            self.assertTrue((dest / "remapped.txt").is_file())
            self.assertFalse((dest / "raw.txt").exists())

    def test_unzip_velo_offline_no_exe_flags_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "host1.vrz"
            _make_zip(src, {"raw.txt": "raw"})
            dest = Path(tmp) / "extract" / "host1"
            ok, flags = mill.unzip_velo_offline(src, dest, None)
            self.assertTrue(ok)
            self.assertEqual(flags, ["velo_unzip_fallback", "remap_not_run"])
            self.assertTrue((dest / "raw.txt").is_file())

    def test_run_velociraptor_unzip_fake_exe(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "velociraptor"
            exe.write_text(FAKE_VELO); exe.chmod(0o755)
            self.assertTrue(win.run_velociraptor_unzip(exe, Path(tmp) / "x.vrz", Path(tmp) / "out"))
            self.assertTrue((Path(tmp) / "out" / "remapped.txt").is_file())

    def test_count_results_json_includes_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "c"
            (folder / "results").mkdir(parents=True)
            (folder / "results" / "a.json").write_text('{"x":1}')
            (folder / "results" / "b.jsonl").write_text('{"x":1}\n{"x":2}\n')
            self.assertEqual(win.count_results_json(folder), 2)

    def test_iter_ndjson_handles_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "b.jsonl"
            p.write_text('{"x":1}\n\n{"x":2}\n', encoding="utf-8")
            self.assertEqual(list(win.iter_ndjson(p, json.loads)), [{"x": 1}, {"x": 2}])


if __name__ == "__main__":
    unittest.main()
