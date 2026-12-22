"""Windows failures must make main() return 1 and set top-level status."""
import importlib.util, json, sys, tempfile, unittest, zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("mill", Path(__file__).with_name("ftp_5_0.py"))
assert spec is not None and spec.loader is not None
mill = importlib.util.module_from_spec(spec); spec.loader.exec_module(mill)

class MainStatus(unittest.TestCase):
    def test_windows_failure_exit_1(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); incoming = root / "incoming"; incoming.mkdir()
            with zipfile.ZipFile(incoming / "sample.zip", "w") as z:
                z.writestr("Results/events.json", "[]")
            fake = SimpleNamespace(run_velo_windows=lambda *a: {"collections": {"sample": {"recmd": "failed"}},
                "errors": [{"collection": "sample", "stage": "recmd"}], "status": "failed", "stages": {}})
            args = ["ftp_5_0.py", "--source", str(incoming), "--unzip", str(root/"extract"),
                    "--out", str(root/"out"), "--db", str(root/"case.db")]
            import io, contextlib
            buf = io.StringIO()
            with patch.object(sys, "argv", args), patch.object(mill, "load_windows", return_value=fake), \
                 contextlib.redirect_stdout(buf):
                rc = mill.main()
            self.assertEqual(rc, 1)
            self.assertEqual(json.loads(buf.getvalue())["status"], "failed")

if __name__ == "__main__":
    unittest.main()
