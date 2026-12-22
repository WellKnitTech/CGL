import json, subprocess, sys, tempfile, unittest, zipfile
from pathlib import Path

class E2E(unittest.TestCase):
    def test_uac_linux_fixture_through_mill(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); src = root / "src"; src.mkdir()
            with zipfile.ZipFile(src / "uac-host-linux-2026.zip", "w") as z:
                z.writestr("uac.log", "hostname: host1\nos: Linux\n")
                z.writestr("home/alice/.bash_history", "whoami\nid\n")
                z.writestr("etc/passwd", "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n")
                z.writestr("var/log/auth.log", "Dec 22 01:02:03 host1 sshd[1]: Accepted password for alice from 10.0.0.1 port 22 ssh2\n")
            out, db = root / "out", root / "case.db"
            r = subprocess.run([sys.executable, str(Path(__file__).parent / "ftp_5_0.py"), "--source", str(src),
                                "--unzip", str(root / "extract"), "--out", str(out), "--db", str(db)],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            report = json.loads((out / "uac-host-linux-2026" / ".COMPLETE").read_text())
            self.assertEqual(report["status"], "ok")
            self.assertIn("whoami", (out / "uac-host-linux-2026" / "shell_history.csv").read_text())
            self.assertIn("alice", (out / "uac-host-linux-2026" / "assets.csv").read_text())
            self.assertIn("archive_sha256", report)
            self.assertEqual(report["digest"]["files"], 4)

if __name__ == "__main__":
    unittest.main()
