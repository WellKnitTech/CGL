"""database (I8): SQLite schema-only + SQL dump CREATE TABLE names only.

Synthetic fixtures only; demo user cbravo. Stdlib mill only; never executes
SQL and never exports row data.
"""
import csv
import importlib.util
import sqlite3
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("mill", Path(__file__).with_name("ftp_5_0.py"))
assert spec is not None and spec.loader is not None
mill = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mill)


def make_sqlite(path: Path, wal: bool = False) -> None:
    if wal:
        conn = sqlite3.connect(path)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("CREATE TABLE events (id INTEGER, user TEXT)")
        conn.execute("INSERT INTO events VALUES (1, 'cbravo')")
        conn.commit()
        # Leave the row uncheckpointed in the WAL, then close without
        # checkpointing by copying the trio as parse_database does.
        conn.close()
    else:
        conn = sqlite3.connect(path)
        conn.execute("CREATE TABLE events (id INTEGER, user TEXT)")
        conn.execute("CREATE TABLE empty_t (id INTEGER)")
        conn.execute("INSERT INTO events VALUES (1, 'cbravo'), (2, 'cbravo')")
        conn.commit()
        conn.close()


def read_csv(path: Path):
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


class DatabaseTests(unittest.TestCase):
    def test_sqlite_schema_only_no_row_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "app.db"
            make_sqlite(db)
            out = Path(tmp) / "out"
            rows, flags, sql_only = mill.parse_database(db, out, collection="app")
            self.assertFalse(sql_only)
            self.assertEqual(flags, [])
            by_table = {r["table_name"]: r for r in rows}
            self.assertEqual(by_table["events"]["columns"], "id;user")
            self.assertEqual(by_table["events"]["column_count"], 2)
            self.assertEqual(by_table["events"]["row_count"], 2)
            self.assertEqual(by_table["empty_t"]["row_count"], 0)
            text = (out / "database_tables.csv").read_text()
            self.assertNotIn("cbravo", text)  # schema only, no row values
            self.assertEqual(read_csv(out / "database_tables.csv"),
                             [{k: str(v) for k, v in r.items()} for r in rows])

    def test_wal_data_survives_via_sidecar_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "app.db"
            make_sqlite(db, wal=True)
            rows, flags, _ = mill.parse_database(db, None, collection="app")
            self.assertEqual(flags, [])
            self.assertEqual(rows[0]["row_count"], 1)

    def test_encrypted_header_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = Path(tmp) / "locked.db"
            db.write_bytes(b"SQLCipher encrypted database" + b"\x00" * 32)
            rows, flags, _ = mill.parse_database(db, None, collection="locked")
            self.assertEqual(rows, [])
            self.assertIn("encrypted_database", flags)
            self.assertEqual(mill.classify_loose_file(db), ("database", ["encrypted_database"]))

    def test_mysql_dump_names_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            dump = Path(tmp) / "dump.sql"
            dump.write_text(
                "-- MySQL dump 10.13\n"
                "CREATE TABLE `events` (`id` int);\n"
                "INSERT INTO `events` VALUES (1, 'cbravo');\n"
                "CREATE TABLE IF NOT EXISTS `users` (`id` int);\n",
                encoding="utf-8")
            rows, flags, sql_only = mill.parse_database(dump, None, collection="dump")
            self.assertTrue(sql_only)
            self.assertEqual(flags, [])
            self.assertEqual([r["table_name"] for r in rows], ["events", "users"])
            self.assertTrue(all(r["format"] == "mysql" and r["columns"] == "" and r["row_count"] == "" for r in rows))
            self.assertEqual(mill.plan_stages("database", format="sql_dump")["database_dump"], "queued")
            self.assertEqual(mill.plan_stages("database")["database_dump"], "run")

    def test_postgres_schema_qualified_and_proprietary_unparsed(self):
        with tempfile.TemporaryDirectory() as tmp:
            pg = Path(tmp) / "pg.sql"
            pg.write_text("-- PostgreSQL database dump\nCREATE TABLE public.events (id integer);\n", encoding="utf-8")
            rows, flags, _ = mill.parse_database(pg, None, collection="pg")
            self.assertEqual([(r["format"], r["table_name"]) for r in rows], [("postgres", "events")])
            prop = Path(tmp) / "prop.sql"
            prop.write_text("INSERT INTO events VALUES (1);\n", encoding="utf-8")
            rows, flags, sql_only = mill.parse_database(prop, None, collection="prop")
            self.assertEqual(rows, [])
            self.assertIn("dump_unparsed", flags)
            self.assertTrue(sql_only)

    def test_huge_dump_streams(self):
        with tempfile.TemporaryDirectory() as tmp:
            dump = Path(tmp) / "big.sql"
            with open(dump, "w", encoding="utf-8") as fh:
                fh.write("CREATE TABLE events (id INTEGER);\n")
                for i in range(20000):
                    fh.write(f"INSERT INTO events VALUES ({i}, 'cbravo');\n")
            rows, flags, _ = mill.parse_database(dump, None, collection="big")
            self.assertEqual([r["table_name"] for r in rows], ["events"])
            self.assertEqual(flags, [])

    def test_process_one_sqlite_ok_and_dump_queued(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, unzip, out = Path(tmp) / "src", Path(tmp) / "unzip", Path(tmp) / "out"
            src.mkdir()
            db = src / "app.db"
            make_sqlite(db)
            report = mill.process_one(db, unzip, out)
            self.assertEqual((report["status"], report["kind"], report["database_rows"]), ("ok", "database", 2))
            self.assertTrue((out / "app" / "database_tables.csv").is_file())
            dump = src / "dump.sql"
            dump.write_text("-- MySQL dump 10.13\nCREATE TABLE events (id int);\n", encoding="utf-8")
            report = mill.process_one(dump, unzip, out)
            self.assertEqual(report["status"], "queued")
            self.assertEqual(report["plan"]["database_dump"], "queued")
            self.assertEqual(report["database_rows"], 1)


if __name__ == "__main__":
    unittest.main()
