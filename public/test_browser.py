import csv, hashlib, importlib.util, sqlite3, tempfile, unittest
from pathlib import Path
spec = importlib.util.spec_from_file_location("mill", Path(__file__).with_name("ftp_5_0.py"))
assert spec is not None and spec.loader is not None
mill = importlib.util.module_from_spec(spec); spec.loader.exec_module(mill)

WEBKIT = 13222310400000000  # 2020-01-01T00:00:00Z in WebKit microseconds
PRTIME = 1577836800000000   # 2020-01-01T00:00:00Z in PRTime microseconds

def _read_csv(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))

def _chromium_history(path):
    conn = sqlite3.connect(path)
    conn.executescript("""
      CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER);
      CREATE TABLE visits(id INTEGER PRIMARY KEY, place_id INTEGER, visit_time INTEGER, transition INTEGER);
      CREATE TABLE downloads(id INTEGER PRIMARY KEY, tab_url TEXT, current_path TEXT, target_path TEXT,
                             total_bytes INTEGER, state INTEGER, start_time INTEGER, end_time INTEGER);
      CREATE TABLE downloads_url_chains(id INTEGER PRIMARY KEY, chain_id INTEGER, url TEXT);
      CREATE TABLE cookies(host_key TEXT, name TEXT, value TEXT, path TEXT, expires_utc INTEGER,
                           is_secure INTEGER, is_httponly INTEGER, creation_utc INTEGER,
                           last_access_time INTEGER, encrypted_value BLOB);
    """)
    conn.execute("INSERT INTO urls VALUES(1,'https://example.test/','Example',3,?)", (WEBKIT,))
    conn.execute("INSERT INTO visits VALUES(1,1,?,8256)", (WEBKIT,))
    conn.execute("INSERT INTO downloads VALUES(1,'https://example.test/f.zip','C:/dl/f.zip','',1234,1,?,?)", (WEBKIT, WEBKIT + 1000000))
    conn.execute("INSERT INTO downloads_url_chains VALUES(1,1,'https://example.test/f.zip')")
    conn.execute("INSERT INTO cookies VALUES('.example.test','sess','SECRET-VALUE','/',?,1,0,?,?,x'00ff')",
                 (WEBKIT, WEBKIT, WEBKIT))
    conn.commit(); conn.close()

def _firefox_places(path):
    conn = sqlite3.connect(path)
    conn.executescript("""
      CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER,
                              last_visit_date INTEGER, hidden INTEGER);
      CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER, visit_type INTEGER);
      CREATE TABLE moz_cookies(host TEXT, name TEXT, value TEXT, path TEXT, expiry INTEGER,
                               isSecure INTEGER, isHttpOnly INTEGER, creationTime INTEGER, lastAccessed INTEGER);
    """)
    conn.execute("INSERT INTO moz_places VALUES(1,'https://mozilla.test/','Mozilla',2,?,0)", (PRTIME,))
    conn.execute("INSERT INTO moz_historyvisits VALUES(1,1,?,1)", (PRTIME,))
    conn.execute("INSERT INTO moz_cookies VALUES('.mozilla.test','pref','FF-SECRET','/',1577836800,1,1,?,?)",
                 (PRTIME, PRTIME))
    conn.commit(); conn.close()

class BrowserSqlite(unittest.TestCase):
    def test_chromium_history_downloads_cookies(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, dest = Path(tmp) / "extract", Path(tmp) / "out"
            (root / "Chrome" / "User Data").mkdir(parents=True)
            _chromium_history(root / "Chrome" / "User Data" / "History")
            counts = mill.parse_browser_sqlite(root, dest, "demo")
            self.assertEqual(counts, {"history": 1, "downloads": 1, "cookies": 1, "flags": []})
            hist = _read_csv(dest / "browser_history.csv")
            self.assertEqual(hist[0]["browser"], "chrome")
            self.assertEqual(hist[0]["visit_utc"], "2020-01-01T00:00:00Z")
            self.assertEqual(hist[0]["transition"], "8256")
            dl = _read_csv(dest / "browser_downloads.csv")
            self.assertEqual(dl[0]["target_path"], "C:/dl/f.zip")
            self.assertEqual(dl[0]["total_bytes"], "1234")
            ck = _read_csv(dest / "browser_cookies.csv")
            self.assertEqual(ck[0]["value_sha256"], hashlib.sha256(b"SECRET-VALUE").hexdigest())
            self.assertEqual(ck[0]["flags"], "value_redacted")
            self.assertNotIn("SECRET-VALUE", (dest / "browser_cookies.csv").read_text())
            self.assertNotIn("00ff", (dest / "browser_cookies.csv").read_text())

    def test_firefox_places_and_cookies(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, dest = Path(tmp) / "extract", Path(tmp) / "out"
            (root / "firefox").mkdir(parents=True)
            _firefox_places(root / "firefox" / "places.sqlite")
            counts = mill.parse_browser_sqlite(root, dest, "demo")
            self.assertEqual(counts["history"], 1)
            self.assertEqual(counts["cookies"], 1)
            hist = _read_csv(dest / "browser_history.csv")
            self.assertEqual(hist[0]["browser"], "firefox")
            self.assertEqual(hist[0]["visit_utc"], "2020-01-01T00:00:00Z")
            ck = _read_csv(dest / "browser_cookies.csv")
            self.assertEqual(ck[0]["value_sha256"], hashlib.sha256(b"FF-SECRET").hexdigest())
            self.assertNotIn("FF-SECRET", (dest / "browser_cookies.csv").read_text())

    def test_missing_table_and_schema_drift_flag_not_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, dest = Path(tmp) / "extract", Path(tmp) / "out"
            root.mkdir(parents=True)
            conn = sqlite3.connect(root / "History")
            conn.execute("CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT)")  # no title/visit cols
            conn.execute("INSERT INTO urls VALUES(1,'https://only.test/')")
            conn.commit(); conn.close()
            counts = mill.parse_browser_sqlite(root, dest, "demo")
            self.assertEqual(counts["history"], 1)
            self.assertIn("missing_table:visits", counts["flags"])
            self.assertIn("missing_table:downloads", counts["flags"])
            self.assertIn("missing_table:cookies", counts["flags"])
            self.assertEqual(_read_csv(dest / "browser_history.csv")[0]["url"], "https://only.test/")

    def test_corrupt_sqlite_header_only_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, dest = Path(tmp) / "extract", Path(tmp) / "out"
            root.mkdir(parents=True)
            (root / "History").write_bytes(b"SQLite format 3\x00" + b"\x00" * 64)
            counts = mill.parse_browser_sqlite(root, dest, "demo")
            self.assertEqual(counts["history"], 0)
            self.assertIn("browser_sqlite_unreadable", counts["flags"])
            self.assertEqual(_read_csv(dest / "browser_history.csv"), [])

    def test_wal_sidecar_copied(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, dest = Path(tmp) / "extract", Path(tmp) / "out"
            root.mkdir(parents=True)
            conn = sqlite3.connect(root / "History")
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER)")
            conn.execute("INSERT INTO urls VALUES(1,'https://wal.test/','WAL',1,?)", (WEBKIT,))
            conn.commit()
            # Leave the connection open so the row lives only in the -wal file.
            counts = mill.parse_browser_sqlite(root, dest, "demo")
            conn.close()
            self.assertIn("wal_sidecar_copied", counts["flags"])
            self.assertEqual(counts["history"], 1)
            self.assertEqual(_read_csv(dest / "browser_history.csv")[0]["url"], "https://wal.test/")

    def test_safari_history_db(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, dest = Path(tmp) / "extract", Path(tmp) / "out"
            (root / "Safari").mkdir(parents=True)
            conn = sqlite3.connect(root / "Safari" / "History.db")
            conn.executescript("""
              CREATE TABLE history_items(id INTEGER PRIMARY KEY, url TEXT, title TEXT);
              CREATE TABLE history_visits(id INTEGER PRIMARY KEY, url TEXT, visit_time REAL, history_item INTEGER);
            """)
            conn.execute("INSERT INTO history_items VALUES(1,'https://safari.test/','Safari')")
            conn.execute("INSERT INTO history_visits VALUES(1,'https://safari.test/',0.0,1)")
            conn.commit(); conn.close()
            counts = mill.parse_browser_sqlite(root, dest, "demo")
            self.assertEqual(counts["history"], 1)
            row = _read_csv(dest / "browser_history.csv")[0]
            self.assertEqual(row["browser"], "safari")
            self.assertEqual(row["visit_utc"], "2001-01-01T00:00:00Z")

    def test_plan_runs_browser_sqlite_only(self):
        plan = mill.plan_stages("browser_artifacts")
        self.assertEqual(plan["browser_sqlite"], "run")
        for s in ("json_csv", "recmd", "hayabusa", "ez_tools", "synology_sqlite",
                  "linux_common", "linux_logs", "cloud_jsonl"):
            self.assertEqual(plan[s], "skip", s)

    def test_loose_classify_and_process(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "History"
            _chromium_history(src)
            self.assertEqual(mill.classify_loose_file(src), ("browser_artifacts", ["probe_required"]))
            report = mill.process_one(src, Path(tmp) / "unzip", Path(tmp) / "out")
            self.assertEqual(report["kind"], "browser_artifacts")
            self.assertEqual(report["browser_counts"]["history"], 1)
            self.assertTrue((Path(tmp) / "out" / "History" / "browser_cookies.csv").is_file())

    def test_velo_guard_keeps_velo_windows(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "extract"
            (root / "Results").mkdir(parents=True)
            (root / "Results" / "x.json").write_text("{}")
            _chromium_history(root / "History")
            self.assertEqual(mill.classify_with_flags(root, "demo.zip")[0], "velo_windows")

    def test_login_data_not_browser(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "Login Data"
            p.write_bytes(b"SQLite format 3\x00" + b"\x00" * 64)
            self.assertEqual(mill.probe_file(p), (None, []))

if __name__ == "__main__":
    unittest.main()
