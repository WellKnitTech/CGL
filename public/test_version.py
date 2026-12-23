import importlib.util, subprocess, sys
from pathlib import Path
import unittest
spec = importlib.util.spec_from_file_location("mill", Path(__file__).with_name("ftp_5_0.py"))
assert spec is not None and spec.loader is not None
mill = importlib.util.module_from_spec(spec); spec.loader.exec_module(mill)
class Version(unittest.TestCase):
    def test_version_matches_file(self):
        self.assertEqual(mill.SCRIPT_VERSION, Path(__file__).resolve().parents[1].joinpath("VERSION").read_text().strip())
    def test_cli_version(self):
        r = subprocess.run([sys.executable, str(Path(__file__).with_name("ftp_5_0.py")), "--version"], capture_output=True, text=True)
        self.assertEqual(r.stdout.strip(), "5.1.0")
if __name__ == "__main__": unittest.main()
