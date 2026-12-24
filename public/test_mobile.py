import csv, hashlib, importlib.util, io, sqlite3, tarfile, tempfile, unittest, zipfile, zlib
from pathlib import Path

def _load(name, fname):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(fname))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    return mod

mill = _load("mill", "ftp_5_0.py")
linux = _load("ftp_linux", "ftp_linux.py")

def _read_csv(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))

def _manifest_db(path,    rows=(( "a1", "HomeDomain", "Library/Preferences/com.example.plist", b"hello"),
                             ("b2", "AppDomain-com.example.app", "Documents/notes.txt", b"12345"))):
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE Files(file_id TEXT, domain TEXT, relative_path TEXT, flags INTEGER, file BLOB)")
    for fid, dom, rel, blob in rows:
        conn.execute("INSERT INTO Files VALUES(?,?,?,?,?)", (fid, dom, rel, 0, blob))
    conn.commit(); conn.close()

def _ab_bytes(encryption="none", compression="1", members=(("apps/com.example/file.txt", b"data"),)):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, data in members:
            info = tarfile.TarInfo(name); info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    header = f"ANDROID BACKUP\n1\n{compression}\n{encryption}\n".encode()
    return header + (zlib.compress(buf.getvalue()) if compression == "1" else buf.getvalue())

class WindowsMobile(unittest.TestCase):
    def test_loose_ab_queued_hash_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "backup.ab"; src.write_bytes(_ab_bytes())
            out, unzip = Path(tmp) / "out", Path(tmp) / "unzip"
            report = mill.process_one(src, unzip, out)
            self.assertEqual(report["kind"], "mobile_backup")
            self.assertEqual(report["status"], "queued")
            self.assertEqual(report["plan"]["mobile_parse"], "queued")
            self.assertEqual(report["plan"]["hayabusa"], "skip")
            self.assertEqual(report["plan"]["recmd"], "skip")
            rows = _read_csv(out / "backup" / "mobile_backup_inventory.csv")
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["platform"], "android")
            self.assertEqual(rows[0]["encrypted"], "false")
            self.assertEqual(rows[0]["sha256"], hashlib.sha256(src.read_bytes()).hexdigest())
            self.assertTrue((out / "backup.COMPLETE").is_file())

    def test_loose_encrypted_ab_flagged_not_decrypted(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "backup-enc.ab"; src.write_bytes(_ab_bytes(encryption="AES-256"))
            report = mill.process_one(src, Path(tmp) / "unzip", Path(tmp) / "out")
            self.assertEqual(report["kind"], "mobile_backup")
            self.assertIn("encrypted_backup", report["flags"])
            rows = _read_csv(Path(tmp) / "out" / "backup-enc" / "mobile_backup_inventory.csv")
            self.assertEqual(rows[0]["encrypted"], "true")

    def test_headerless_ab_probe_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "mystery.ab"; src.write_bytes(b"not a backup")
            self.assertEqual(mill.classify_loose_file(src), ("mobile_backup", ["probe_required"]))

    def test_ios_dir_queued_inventory_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "ios-backup"
            root.mkdir(); _manifest_db(root / "Manifest.db")
            (root / "Info.plist").write_text("<plist/>")
            (root / "Manifest.plist").write_text("<plist><dict><key>IsEncrypted</key><false/></dict></plist>")
            report = mill.process_one(root, Path(tmp) / "unzip", Path(tmp) / "out")
            self.assertEqual(report["kind"], "mobile_backup")
            self.assertEqual(report["status"], "queued")
            rows = _read_csv(Path(tmp) / "out" / "ios-backup" / "mobile_backup_inventory.csv")
            self.assertTrue(any(r["source_file"] == "Manifest.db" and r["platform"] == "ios" for r in rows))

class LinuxMobileParse(unittest.TestCase):
    def _run(self, report, source_root, out):
        return linux.mobile_parse(report, source_root, out)

    def test_manifest_db_mapping(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "ios-backup"; root.mkdir()
            _manifest_db(root / "Manifest.db")
            out = Path(tmp) / "out"
            marker = self._run({"collection": "ios-backup", "kind": "mobile_backup",
                                "extract": str(root)}, Path(tmp), out)
            self.assertEqual(marker["status"], "ok")
            self.assertEqual(marker["stages"]["mobile_parse"], "success")
            self.assertIn("tool_missing", marker["flags"])
            rows = _read_csv(out / "ios-backup" / "mobile_inventory.csv")
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["domain"], "HomeDomain")
            self.assertEqual(rows[0]["relativePath"], "Library/Preferences/com.example.plist")
            self.assertEqual(rows[0]["fileID"], "a1")
            self.assertEqual(rows[0]["size"], "5")

    def test_encrypted_manifest_db_flag_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "enc"; root.mkdir()
            (root / "Manifest.db").write_bytes(b"keybag-not-sqlite")
            out = Path(tmp) / "out"
            marker = self._run({"collection": "enc", "kind": "mobile_backup",
                                "extract": str(root)}, Path(tmp), out)
            self.assertEqual(marker["status"], "ok")
            self.assertIn("encrypted_backup", marker["flags"])
            self.assertEqual(_read_csv(out / "enc" / "mobile_inventory.csv"), [])

    def test_unencrypted_ab_tar_listing(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "backup.ab"; src.write_bytes(_ab_bytes())
            out = Path(tmp) / "out"
            marker = self._run({"collection": "backup", "kind": "mobile_backup",
                                "source": str(src)}, Path(tmp), out)
            self.assertEqual(marker["status"], "ok")
            rows = _read_csv(out / "backup" / "mobile_inventory.csv")
            self.assertEqual(rows[-1]["relativePath"], "apps/com.example/file.txt")
            self.assertEqual(rows[-1]["size"], "4")

    def test_truncated_ab_flagged_failed(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "trunc.ab"
            src.write_bytes(b"ANDROID BACKUP\n1\n1\nnone\n" + zlib.compress(b"partial")[:4])
            out = Path(tmp) / "out"
            marker = self._run({"collection": "trunc", "kind": "mobile_backup",
                                "source": str(src)}, Path(tmp), out)
            self.assertEqual(marker["status"], "failed")
            self.assertIn("truncated_backup", marker["flags"])

    def test_encrypted_ab_no_listing(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "enc.ab"; src.write_bytes(_ab_bytes(encryption="AES-256"))
            out = Path(tmp) / "out"
            marker = self._run({"collection": "enc", "kind": "mobile_backup",
                                "source": str(src)}, Path(tmp), out)
            self.assertEqual(marker["status"], "ok")
            self.assertIn("encrypted_backup", marker["flags"])
            self.assertEqual(_read_csv(out / "enc" / "mobile_inventory.csv"), [])

    def test_zip_member_read_in_memory(self):
        with tempfile.TemporaryDirectory() as tmp:
            zpath = Path(tmp) / "ios-backup.zip"
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("Manifest.db", b"")  # placeholder replaced below
            # Build a real Manifest.db then zip it.
            db = Path(tmp) / "Manifest.db"; _manifest_db(db)
            with zipfile.ZipFile(zpath, "w") as zf:
                zf.write(db, "Manifest.db"); zf.writestr("Info.plist", "<plist/>")
            out = Path(tmp) / "out"
            marker = self._run({"collection": "ios-backup", "kind": "mobile_backup",
                                "source": str(zpath)}, Path(tmp), out)
            self.assertEqual(marker["status"], "ok")
            self.assertEqual(len(_read_csv(out / "ios-backup" / "mobile_inventory.csv")), 2)

if __name__ == "__main__":
    unittest.main()
