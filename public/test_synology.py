"""All-table Synology SQLite dump (plan 6, task 3.1)."""
import csv
import importlib.util
import json
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

spec = importlib.util.spec_from_file_location("mill", Path(__file__).with_name("ftp_5_0.py"))
assert spec is not None and spec.loader is not None
mill = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mill)


def make_db(path: Path, tables: dict[str, tuple[str, list[tuple]]], wal: bool = False):
    """Create a DB; returns the open connection when wal=True (uncheckpointed)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    if wal:
        conn.execute("PRAGMA journal_mode=WAL")
    for name, (ddl, rows) in tables.items():
        conn.execute(f'CREATE TABLE "{name}" ({ddl})')
        conn.executemany(
            f'INSERT INTO "{name}" VALUES ({",".join("?" for _ in ddl.split(","))})', rows)
    conn.commit()
    if not wal:
        conn.close()
        return None
    return conn


def read_csv(path: Path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


class DumpSqlite(unittest.TestCase):
    def test_every_table_dumped_including_empty_and_autoincrement(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / "extract" / "var" / "log" / "synolog" / ".SYNOCONNDB"
            make_db(db, {
                "logs": ("id INTEGER PRIMARY KEY AUTOINCREMENT, user TEXT, ip TEXT",
                         [(None, "cbravo", "10.0.0.1"), (None, "admin", "10.0.0.2")]),
                "meta": ("k TEXT, v TEXT", [("ver", "1")]),
                "empty_tbl": ("a TEXT", []),
            })
            dest = root / "out"
            counts = mill.dump_sqlite(db, dest, "SYNOCONNDB")
            self.assertEqual(counts, {"empty_tbl": 0, "logs": 2, "meta": 1})
            self.assertEqual(read_csv(dest / "SYNOCONNDB_logs.csv"),
                             [{"id": "1", "user": "cbravo", "ip": "10.0.0.1"},
                              {"id": "2", "user": "admin", "ip": "10.0.0.2"}])
            self.assertEqual(read_csv(dest / "SYNOCONNDB_empty_tbl.csv"), [])
            self.assertFalse((dest / "SYNOCONNDB_sqlite_sequence.csv").exists())
            # Source untouched / still openable.
            conn = sqlite3.connect(str(db)); self.assertEqual(
                conn.execute("SELECT COUNT(*) FROM logs").fetchone()[0], 2); conn.close()

    def test_uncheckpointed_wal_rows_survive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / "extract" / ".SYNOSYSDB"
            conn = make_db(db, {"events": ("t INTEGER, msg TEXT", [(1, "checkpointed")])}, wal=True)
            try:
                conn.execute("INSERT INTO events VALUES (2, 'wal-only')")
                conn.commit()
                self.assertTrue((Path(str(db) + "-wal")).is_file())
                counts = mill.dump_sqlite(db, root / "out", "SYNOSYSDB")
            finally:
                conn.close()
            self.assertEqual(counts, {"events": 2})
            self.assertEqual([r["msg"] for r in read_csv(root / "out" / "SYNOSYSDB_events.csv")],
                             ["checkpointed", "wal-only"])

    def test_corrupt_db_returns_empty_no_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad = root / ".SYNOCONNDB"; bad.write_bytes(b"not a sqlite file" * 8)
            self.assertEqual(mill.dump_sqlite(bad, root / "out", "SYNOCONNDB"), {})


class DumpSynologyCsv(unittest.TestCase):
    def test_all_labels_and_unknown_generic(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); extract = root / "extract"
            cases = {
                ".SYNOCONNDB": "SYNOCONNDB", ".SYNOSYSDB": "SYNOSYSDB",
                ".SYNOSYSLOGDB": "SYNOSYSLOGDB", ".SYNOACCOUNTDB": "SYNOACCOUNTDB",
                ".SYNODRIVE": "SYNODRIVE", ".SYNODRIVE2DB": "SYNODRIVE2DB",
                ".SYNOPOSTGRES": "SYNOPOSTGRES", ".SYNOWEIRDB": "SYNOWEIRDB",
            }
            for name in cases:
                make_db(extract / "var" / "log" / "synolog" / name,
                        {"t": ("v TEXT", [(name,)])})
            # Non-DB noise must be ignored.
            (extract / "var" / "log" / "synolog" / "notes.txt").write_text("x")
            counts = mill.dump_synology_csv(extract, root / "out")
            self.assertEqual(counts, {label: 1 for label in cases.values()})
            for label in cases.values():
                self.assertEqual(read_csv(root / "out" / f"{label}_t.csv"), [{"v": list(cases)[list(cases.values()).index(label)]}])

    def test_synology_label_sidecars_and_non_syn(self):
        self.assertIsNone(mill.synology_label(".SYNOCONNDB-wal"))
        self.assertIsNone(mill.synology_label(".SYNOCONNDB-shm"))
        self.assertIsNone(mill.synology_label("random.db"))
        self.assertEqual(mill.synology_label("SYNOCONNDB"), "SYNOCONNDB")
        self.assertEqual(mill.synology_label(".SYNODRIVE"), "SYNODRIVE")


class SynologyThroughMill(unittest.TestCase):
    def test_generic_db_classifies_and_dumps(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            db = root / "stage" / ".SYNOWEIRDB"
            make_db(db, {"logs": ("user TEXT, msg TEXT", [("cbravo", "hello")])})
            extract = root / "extract"; extract.mkdir()
            import shutil; shutil.copy2(db, extract / ".SYNOWEIRDB")
            kind, _ = mill.classify_with_flags(extract, "uac-nas-2026.zip")
            self.assertEqual(kind, "uac_synology")

    def test_zip_collection_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); src = root / "src"; src.mkdir()
            db = root / "stage" / ".SYNOCONNDB"
            make_db(db, {"logs": ("user TEXT, ip TEXT", [("cbravo", "10.0.0.1")]),
                         "other": ("v TEXT", [("x",)])})
            with zipfile.ZipFile(src / "uac-nas-2026.zip", "w") as z:
                z.writestr("uac.log", "hostname: nas1\nos: Linux\n")
                z.write(db, "var/log/synolog/.SYNOCONNDB")
            out, dbp = root / "out", root / "case.db"
            r = subprocess.run([sys.executable, str(Path(__file__).parent / "ftp_5_0.py"),
                                "--source", str(src), "--unzip", str(root / "extract"),
                                "--out", str(out), "--db", str(dbp)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            coll = out / "uac-nas-2026"
            self.assertEqual(read_csv(coll / "SYNOCONNDB_logs.csv"),
                             [{"user": "cbravo", "ip": "10.0.0.1"}])
            self.assertTrue((coll / "SYNOCONNDB_other.csv").is_file())
            report = json.loads((coll / ".COMPLETE").read_text())
            self.assertEqual(report["synology_counts"], {"SYNOCONNDB": 2})
            self.assertEqual(report["conn_rows"], 2)


if __name__ == "__main__":
    unittest.main()
