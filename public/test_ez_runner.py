"""EZ runner: fake EZ executables, canonical CSVs, markers, skip/flag rules."""
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

PUBLIC = Path(__file__).parent
sys.path.insert(0, str(PUBLIC))

spec = importlib.util.spec_from_file_location("ftp_windows", PUBLIC / "ftp_windows.py")
assert spec is not None and spec.loader is not None
win = importlib.util.module_from_spec(spec)
sys.modules["ftp_windows"] = win
spec.loader.exec_module(win)

from ftp_win import ez  # noqa: E402


FAKE_DB_BROWSER = r'''#!/usr/bin/env python3
import csv, sqlite3, sys
from pathlib import Path
args = sys.argv[1:]
assert "-R" in args and "-q" in args, args
script = Path(args[args.index("-s") + 1])
db = args[-1]
conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
out = None
for line in script.read_text(encoding="utf-8").splitlines():
    if line.startswith('.output "'):
        out = Path(line[len('.output "'):-1]); out.parent.mkdir(parents=True, exist_ok=True)
    elif line.startswith("SELECT "):
        cur = conn.execute(line.rstrip(";"))
        with out.open("w", newline="", encoding="utf-8") as f:
            w = csv.writer(f); w.writerow([d[0] for d in cur.description]); w.writerows(cur)
    elif line == ".output stdout":
        out = None
'''


FAKE_EXE = r'''#!/usr/bin/env python3
import sys
from pathlib import Path
args = sys.argv[1:]
csv_dir = Path(args[args.index("--csv") + 1]) if "--csv" in args else None
if csv_dir is None:
    sys.exit(2)
csv_dir.mkdir(parents=True, exist_ok=True)
if "--csvf" in args:
    name = args[args.index("--csvf") + 1]
else:
    name = "Deduplicated.csv" if "--dedupe" in args else "generated.csv"
(csv_dir / name).write_text("col1,col2\n1,2\n", encoding="utf-8")
'''


class EzRunner(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.extract = self.root / "Extracted" / "host1"
        (self.extract / "results").mkdir(parents=True)
        self.out = self.root / "CSVOutput"
        self.ez_dir = self.root / "ez"
        self.ez_dir.mkdir()

    def tearDown(self):
        self.tmp.cleanup()

    def _pin(self, path):
        """Record ``path``'s current SHA-256 in the ez_dir allow-list."""
        import hashlib, json
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        allow = self.ez_dir / ez.EZ_ALLOWLIST_FILENAME
        data = json.loads(allow.read_text()) if allow.is_file() else {}
        data[path.name] = [digest]
        allow.write_text(json.dumps(data, indent=2), encoding="utf-8")
        return digest

    def _fake_exe(self, name, body=FAKE_EXE, pin=True):
        path = self.ez_dir / name
        path.write_text(body, encoding="utf-8")
        path.chmod(0o755)
        if pin:
            self._pin(path)
        return path

    def _unpinned_exe(self, name, body=FAKE_EXE):
        return self._fake_exe(name, body, pin=False)

    def _artifact(self, name, sub="results"):
        p = self.extract / sub / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"fake artifact")
        return p

    def test_success_canonical_marker_and_original_kept(self):
        self._fake_exe("MFTECmd.exe")
        self._artifact("$MFT")
        result = win.run_ez_tools(self.extract, self.out, ez_dir=self.ez_dir,
                                  tools=[ez.get_ez_tool("MFTECmd")])
        entry = result["tools"]["MFTECmd"]
        self.assertEqual(entry["status"], "success")
        canonical = self.out / "host1" / "MFTECmd.csv"
        self.assertTrue(canonical.is_file())
        self.assertEqual(canonical.read_text().strip(), "col1,col2\n1,2")
        self.assertTrue((self.out / "host1" / "MFTECmd.COMPLETE").is_file())
        self.assertTrue((self.extract / "_ez" / "MFTECmd" / "MFTECmd.csv").is_file(),
                        "original tool CSV kept in extract tree")
        self.assertEqual(result["flags"], [])
        self.assertTrue(entry["verified"])
        self.assertEqual(entry["sha256"], result["ez_sha256"]["MFTECmd"])
        marker = json.loads((self.out / "host1" / "MFTECmd.COMPLETE").read_text())
        self.assertEqual(marker["sha256"], entry["sha256"])

    def test_missing_exe_flagged_and_skipped(self):
        self._artifact("$MFT")
        result = win.run_ez_tools(self.extract, self.out, ez_dir=self.ez_dir,
                                  tools=[ez.get_ez_tool("MFTECmd")])
        self.assertEqual(result["tools"]["MFTECmd"]["status"], "skipped")
        self.assertIn("MFTECmd_missing", result["flags"])
        self.assertFalse((self.out / "host1" / "MFTECmd.csv").exists())

    def test_no_artifact_skipped_without_flag(self):
        self._fake_exe("MFTECmd.exe")
        result = win.run_ez_tools(self.extract, self.out, ez_dir=self.ez_dir,
                                  tools=[ez.get_ez_tool("MFTECmd")])
        self.assertEqual(result["tools"]["MFTECmd"]["status"], "skipped")
        self.assertEqual(result["flags"], [])

    def test_already_complete_not_rerun(self):
        self._fake_exe("MFTECmd.exe")
        self._artifact("$MFT")
        win.run_ez_tools(self.extract, self.out, ez_dir=self.ez_dir,
                         tools=[ez.get_ez_tool("MFTECmd")])
        def boom(*_a, **_k):
            raise AssertionError("runner must not run for completed tool")
        result = win.run_ez_tools(self.extract, self.out, ez_dir=self.ez_dir,
                                  tools=[ez.get_ez_tool("MFTECmd")], runner=boom)
        self.assertEqual(result["tools"]["MFTECmd"]["status"], "skipped")

    def test_failed_tool_no_marker(self):
        self._fake_exe("MFTECmd.exe", "#!/bin/sh\nexit 3\n")
        self._artifact("$MFT")
        result = win.run_ez_tools(self.extract, self.out, ez_dir=self.ez_dir,
                                  tools=[ez.get_ez_tool("MFTECmd")])
        self.assertEqual(result["tools"]["MFTECmd"]["status"], "failed")
        self.assertFalse((self.out / "host1" / "MFTECmd.COMPLETE").exists())

    def test_directory_tool_uses_generated_csv_name(self):
        self._fake_exe("SBECmd.exe")
        self._artifact("NTUSER.DAT")
        result = win.run_ez_tools(self.extract, self.out, ez_dir=self.ez_dir,
                                  tools=[ez.get_ez_tool("ShellBagsExplorer")])
        self.assertEqual(result["tools"]["ShellBagsExplorer"]["status"], "success")
        self.assertTrue((self.out / "host1" / "ShellBagsExplorer.csv").is_file())

    def _synology_db(self, name=".SYNOCONNDB", tables=None, sub="var/log/synolog"):
        import sqlite3
        tables = tables or {"logs": ("user TEXT, ip TEXT", [("cbravo", "10.0.0.1")]),
                            "meta": ("k TEXT, v TEXT", [("ver", "1")])}
        p = self.extract / sub / name
        p.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(p))
        for tname, (ddl, rows) in tables.items():
            conn.execute(f'CREATE TABLE "{tname}" ({ddl})')
            conn.executemany(f'INSERT INTO "{tname}" VALUES ({",".join("?" for _ in ddl.split(","))})', rows)
        conn.commit(); conn.close()
        return p

    def test_synology_enrichment_success(self):
        self._fake_exe("sqlitebrowser.exe", FAKE_DB_BROWSER)
        db = self._synology_db()
        # Sidecar must not be treated as a second DB.
        Path(str(db) + "-wal").write_bytes(b"sidecar")
        result = win.run_ez_tools(self.extract, self.out, ez_dir=self.ez_dir,
                                  tools=[ez.get_ez_tool("DB Browser")])
        entry = result["tools"]["DB Browser"]
        self.assertEqual(entry["status"], "success", entry)
        self.assertEqual(entry["synology"]["SYNOCONNDB"]["status"], "success")
        self.assertIn("synology_ez_enrichment", result["flags"])
        self.assertEqual((self.out / "host1" / "SYNOCONNDB_ez_logs.csv").read_text().strip(),
                         "user,ip\ncbravo,10.0.0.1")
        self.assertTrue((self.out / "host1" / "SYNOCONNDB_ez_meta.csv").is_file())
        self.assertTrue((self.out / "host1" / "DB Browser-SYNOCONNDB.COMPLETE").is_file())
        self.assertTrue((self.extract / "_ez" / "DB Browser" / "SYNOCONNDB"
                         / "SYNOCONNDB_ez_logs.csv").is_file(), "original kept in extract")
        self.assertFalse((self.out / "host1" / "SYNOCONNDB_logs.csv").exists(),
                         "enrichment must not clobber the Python dump name")
        # Second run: marker short-circuits.
        def boom(*_a, **_k):
            raise AssertionError("enrichment must not rerun when complete")
        again = win.run_ez_tools(self.extract, self.out, ez_dir=self.ez_dir,
                                 tools=[ez.get_ez_tool("DB Browser")], runner=boom)
        self.assertEqual(again["tools"]["DB Browser"]["synology"]["SYNOCONNDB"]["status"],
                         "skipped")

    def test_synology_missing_exe_flagged(self):
        self._synology_db()
        result = win.run_ez_tools(self.extract, self.out, ez_dir=self.ez_dir,
                                  tools=[ez.get_ez_tool("DB Browser")])
        self.assertEqual(result["tools"]["DB Browser"]["status"], "skipped")
        self.assertIn("DB Browser_missing", result["flags"])
        self.assertNotIn("synology_ez_enrichment", result["flags"])
        self.assertFalse((self.out / "host1" / "SYNOCONNDB_ez_logs.csv").exists())

    def test_non_synology_db_still_needs_ez_sql(self):
        self._fake_exe("sqlitebrowser.exe", FAKE_DB_BROWSER)
        self._artifact("plain.db")
        result = win.run_ez_tools(self.extract, self.out, ez_dir=self.ez_dir,
                                  tools=[ez.get_ez_tool("DB Browser")])
        self.assertEqual(result["tools"]["DB Browser"]["status"], "skipped")
        self.assertEqual(result["flags"], [])

    def test_synology_label_and_sql_script(self):
        self.assertEqual(ez.synology_label(".SYNOCONNDB"), "SYNOCONNDB")
        self.assertEqual(ez.synology_label(".SYNODRIVE2DB"), "SYNODRIVE2DB")
        self.assertEqual(ez.synology_label(".SYNOWEIRDB"), "SYNOWEIRDB")
        self.assertIsNone(ez.synology_label(".SYNOCONNDB-wal"))
        self.assertIsNone(ez.synology_label("random.db"))
        db = self._synology_db(".SYNOWEIRDB", {"logs": ("user TEXT", [("cbravo",)])})
        script = ez.build_synology_sql_script(db, self.root / "stage", "SYNOWEIRDB")
        self.assertIn('SELECT * FROM "logs";', script)
        self.assertIn("SYNOWEIRDB_ez_logs.csv", script)
        bad = self.extract / ".SYNOBADDB"; bad.write_bytes(b"not sqlite")
        self.assertIsNone(ez.build_synology_sql_script(bad, self.root / "stage", "SYNOBADDB"))

    def test_run_velo_windows_auto_enables_ez_when_exe_found(self):
        self._fake_exe("MFTECmd.exe")
        seen = {}
        def fake_pipeline(cli, config, config_path, script_dir, paths):
            seen["ez"] = cli.ez
            return {}
        cli = SimpleNamespace(source=None, unzip=None, out=None, ez=False,
                              ez_tools_dir=str(self.ez_dir), recmd=False,
                              hayabusa=False, bulk_hayabusa=False)
        with patch.object(win, "run_pipeline", side_effect=fake_pipeline), \
             patch.object(win, "load_paths_from_config", return_value={
                 "source_root": Path("/s"), "unzip_root": Path("/u"),
                 "output_root": Path("/o"), "hayabusa_out": Path("/h"),
                 "ez_tools_dir": self.ez_dir}):
            win.run_velo_windows([Path("/s/host1.zip")], {}, Path("cfg.json"), Path("."), cli)
        self.assertTrue(seen["ez"])


class EzSha256Pinning(EzRunner):
    """SHA256 allow-list: fail closed, never execute an unpinned exe."""

    def _boom_runner(self, *_a, **_k):
        raise AssertionError("refused exe must never be executed")

    def test_unlisted_digest_refused_and_flagged(self):
        self._unpinned_exe("MFTECmd.exe")  # allow-list exists, no entry for it
        (self.ez_dir / ez.EZ_ALLOWLIST_FILENAME).write_text(
            json.dumps({"PECmd.exe": ["0" * 64]}), encoding="utf-8")
        self._artifact("$MFT")
        result = win.run_ez_tools(self.extract, self.out, ez_dir=self.ez_dir,
                                  tools=[ez.get_ez_tool("MFTECmd")],
                                  runner=self._boom_runner)
        entry = result["tools"]["MFTECmd"]
        self.assertEqual(entry["status"], "skipped")
        self.assertFalse(entry["verified"])
        self.assertIn("MFTECmd_sha256_mismatch", result["flags"])
        self.assertFalse((self.out / "host1" / "MFTECmd.csv").exists())
        self.assertFalse((self.out / "host1" / "MFTECmd.COMPLETE").exists())
        self.assertNotIn("MFTECmd", result["ez_sha256"])

    def test_tampered_file_refused(self):
        path = self._fake_exe("MFTECmd.exe")  # pinned, then mutated
        path.write_bytes(path.read_bytes() + b"# tampered\n")
        self._artifact("$MFT")
        result = win.run_ez_tools(self.extract, self.out, ez_dir=self.ez_dir,
                                  tools=[ez.get_ez_tool("MFTECmd")],
                                  runner=self._boom_runner)
        entry = result["tools"]["MFTECmd"]
        self.assertEqual(entry["status"], "skipped")
        self.assertIn("MFTECmd_sha256_mismatch", result["flags"])
        self.assertFalse((self.out / "host1" / "MFTECmd.csv").exists())

    def test_missing_allowlist_file_fails_closed(self):
        self._fake_exe("MFTECmd.exe")
        (self.ez_dir / ez.EZ_ALLOWLIST_FILENAME).unlink()  # pin file gone
        self._artifact("$MFT")
        result = win.run_ez_tools(self.extract, self.out, ez_dir=self.ez_dir,
                                  tools=[ez.get_ez_tool("MFTECmd")],
                                  runner=self._boom_runner)
        entry = result["tools"]["MFTECmd"]
        self.assertEqual(entry["status"], "skipped")
        self.assertIn("MFTECmd_sha256_allowlist_missing", result["flags"])
        self.assertFalse((self.out / "host1" / "MFTECmd.csv").exists())

    def test_malformed_allowlist_fails_closed(self):
        self._fake_exe("MFTECmd.exe")
        (self.ez_dir / ez.EZ_ALLOWLIST_FILENAME).write_text("{not json", encoding="utf-8")
        self._artifact("$MFT")
        result = win.run_ez_tools(self.extract, self.out, ez_dir=self.ez_dir,
                                  tools=[ez.get_ez_tool("MFTECmd")],
                                  runner=self._boom_runner)
        self.assertIn("MFTECmd_sha256_allowlist_missing", result["flags"])
        self.assertEqual(result["tools"]["MFTECmd"]["status"], "skipped")

    def test_synology_unpinned_db_browser_refused(self):
        self._unpinned_exe("sqlitebrowser.exe", FAKE_DB_BROWSER)
        (self.ez_dir / ez.EZ_ALLOWLIST_FILENAME).write_text(
            json.dumps({"MFTECmd.exe": ["0" * 64]}), encoding="utf-8")
        self._synology_db()
        result = win.run_ez_tools(self.extract, self.out, ez_dir=self.ez_dir,
                                  tools=[ez.get_ez_tool("DB Browser")],
                                  runner=self._boom_runner)
        self.assertIn("DB Browser_sha256_mismatch", result["flags"])
        self.assertEqual(result["tools"]["DB Browser"]["status"], "skipped")
        self.assertFalse((self.out / "host1" / "SYNOCONNDB_ez_logs.csv").exists())


if __name__ == "__main__":
    unittest.main()
