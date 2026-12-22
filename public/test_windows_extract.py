import importlib.util, tempfile, unittest, zipfile
from pathlib import Path
spec = importlib.util.spec_from_file_location("extract", Path(__file__).parent / "ftp_win" / "extract.py")
assert spec is not None and spec.loader is not None
ex = importlib.util.module_from_spec(spec); spec.loader.exec_module(ex)

class SafeExtract(unittest.TestCase):
    def test_zip_slip_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); z = root / "bad.zip"
            with zipfile.ZipFile(z, "w") as f: f.writestr("../evil.txt", "x")
            with self.assertRaises(ValueError): ex.safe_zip_extract(z, root / "dest")
            self.assertFalse((root / "evil.txt").exists())
    def test_normal_extract(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); z = root / "ok.zip"
            with zipfile.ZipFile(z, "w") as f: f.writestr("a/b.txt", "hi")
            ex.safe_zip_extract(z, root / "dest")
            self.assertEqual((root / "dest" / "a" / "b.txt").read_text(), "hi")

if __name__ == "__main__":
    unittest.main()
