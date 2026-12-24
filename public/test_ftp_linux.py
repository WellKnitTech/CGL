"""ftp_linux.py skeleton (P0 task 0.6): CLI, PID lock, queued scan, doctor."""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

spec = importlib.util.spec_from_file_location("ftp_linux", Path(__file__).with_name("ftp_linux.py"))
assert spec is not None and spec.loader is not None
mill = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mill)

HERE = Path(__file__).with_name("ftp_linux.py")


def run_cli(*args, env=None):
    full_env = {**os.environ, **(env or {})}
    return subprocess.run([sys.executable, str(HERE), *args],
                          capture_output=True, text=True, env=full_env)


def queued_report(name="host1", kind="disk_image"):
    return {"script_version": "5.0.0", "collection": name, "status": "queued",
            "host": name, "kind": kind, "archive": f"{name}.raw",
            "source": f"/src/{name}.raw", "plan": {"linux": "queued"}, "flags": []}


class VersionAndDoctor(unittest.TestCase):
    def test_version_matches_file(self):
        self.assertEqual(mill.SCRIPT_VERSION,
                         Path(__file__).resolve().parents[1].joinpath("VERSION").read_text().strip())

    def test_cli_version(self):
        r = run_cli("--version")
        self.assertEqual(r.returncode, 0)
        self.assertEqual(r.stdout.strip(), mill.SCRIPT_VERSION)

    def test_doctor_json_missing_tools(self):
        # Empty PATH: every tool absent, JSON still emitted, exit 1.
        with tempfile.TemporaryDirectory() as tmp:
            r = run_cli("--doctor", env={"PATH": tmp})
            self.assertEqual(r.returncode, 1)
            report = json.loads(r.stdout)
            self.assertEqual(report["version"], mill.SCRIPT_VERSION)
            self.assertFalse(report["all_present"])
            self.assertTrue(all(not v for v in report["checks"].values()))
            self.assertEqual(set(report["checks"]), set(mill.TOOLS))

    def test_doctor_json_fake_tools_present(self):
        with tempfile.TemporaryDirectory() as tmp:
            bindir = Path(tmp)
            for name in mill.TOOLS:
                script = bindir / name
                script.write_text("#!/bin/sh\necho fake-1.0\n")
                script.chmod(0o755)
            r = run_cli("--doctor", env={"PATH": str(bindir)})
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            report = json.loads(r.stdout)
            self.assertTrue(report["all_present"])
            self.assertTrue(all(v for v in report["checks"].values()))
            self.assertEqual(report["tools"]["fls"]["version"], "fake-1.0")


class IcatDestContainment(unittest.TestCase):
    """Evidence-controlled fls paths must never escape the unzip tree."""

    def test_traversal_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "tsk"
            for bad in ("../outside", "etc/../../outside", "/etc/passwd/../../x",
                        "..\\..\\outside", "", "/"):
                with self.subTest(path=bad):
                    self.assertIsNone(mill._icat_dest(base, bad))

    def test_normal_paths_stay_under_unzip(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "tsk"
            self.assertEqual(mill._icat_dest(base, "/etc/passwd"),
                             (base / "etc" / "passwd").resolve())
            self.assertEqual(mill._icat_dest(base, "home/al/.bash_history"),
                             (base / "home" / "al" / ".bash_history").resolve())


class PidLockTest(unittest.TestCase):
    def test_second_acquire_blocked_and_stale_taken_over(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            first = mill.PidLock(out)
            self.assertTrue(first.acquire())
            self.assertEqual((out / mill.LOCK_NAME).read_text().strip(), str(os.getpid()))
            second = mill.PidLock(out)
            self.assertFalse(second.acquire())
            first.release()
            self.assertFalse((out / mill.LOCK_NAME).exists())
            # Stale lock (dead pid) is taken over.
            (out / mill.LOCK_NAME).write_text("999999")
            third = mill.PidLock(out)
            self.assertTrue(third.acquire())
            third.release()


class QueuedScan(unittest.TestCase):
    def test_no_markers_exits_cleanly(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, out = Path(tmp) / "src", Path(tmp) / "out"
            src.mkdir()
            r = run_cli("--source", str(src), "--out", str(out))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)["count"], 0)

    def test_missing_roots_errors(self):
        self.assertEqual(run_cli().returncode, 2)

    def test_queued_marker_found_and_done_excluded(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "out"
            (out / "host1").mkdir(parents=True)
            (out / "host1" / ".COMPLETE").write_text(json.dumps(queued_report("host1")))
            (out / "host2.COMPLETE").write_text(json.dumps(queued_report("host2", "memory_image")))
            (out / "host3.COMPLETE").write_text(json.dumps(
                {**queued_report("host3"), "status": "ok", "plan": {"linux": "run"}}))
            found = mill.find_queued(out)
            self.assertEqual([q["collection"] for q in found], ["host1", "host2"])
            # Linux worker finished host1 -> no longer queued.
            (out / "host1.linux.COMPLETE").write_text(json.dumps({"collection": "host1", "status": "ok"}))
            self.assertEqual([q["collection"] for q in mill.find_queued(out)], ["host2"])

    def test_config_roots(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, out = Path(tmp) / "src", Path(tmp) / "out"
            src.mkdir()
            cfg = Path(tmp) / "cfg.json"
            cfg.write_text(json.dumps({"source_root": str(src), "output_root": str(out)}))
            r = run_cli("--config", str(cfg))
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)["count"], 0)


def make_fake_tools(bindir: Path, icat_log: Path) -> None:
    bindir.mkdir(parents=True, exist_ok=True)
    scripts = {
        "img_stat": """#!/bin/sh
if [ "$1" = "--version" ]; then echo "img_stat fake-1.0"; exit 0; fi
printf 'IMAGE TYPE: raw\\nSECTOR SIZE: 512\\nMEDIA SIZE: 1073741824\\n'
""",
        "mmls": """#!/bin/sh
if [ "$1" = "--version" ]; then echo "mmls fake-1.0"; exit 0; fi
printf 'DOS Partition Table\\n1 0000002048 0000004095 0000002048 Linux\\n'
""",
        "fsstat": """#!/bin/sh
if [ "$1" = "--version" ]; then echo "fsstat fake-1.0"; exit 0; fi
printf 'FILE SYSTEM TYPE: EXT4\\nVolume Name: fake\\n'
""",
        "fls": """#!/bin/sh
if [ "$1" = "--version" ]; then echo "fls fake-1.0"; exit 0; fi
printf 'r/r 12:0.0:0:0:0 1024 Thu Jan  1 00:00:00 1970 /etc/passwd\\n'
printf 'r/r 13:0.0:0:0:0 4096 Thu Jan  1 00:00:00 1970 /bin/ls\\n'
printf '*r/r 14:0.0:0:0:0 2048 Thu Jan  1 00:00:00 1970 /var/log/auth.log\\n'
printf 'r/r 15:0.0:0:0:0 128 Thu Jan  1 00:00:00 1970 /home/cbravo/.bash_history\\n'
""",
        "icat": f"""#!/bin/sh
if [ "$1" = "--version" ]; then echo "icat fake-1.0"; exit 0; fi
echo "$@" >> "{icat_log}"
case "$*" in *12*) printf 'root:x:0:0:root:/root:/bin/bash\\n';; *14*) printf 'fake auth log\\n';; *15*) printf 'ls\\n';; *) exit 1;; esac
""",
        "ewfinfo": "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo ewfinfo fake-1.0; exit 0; fi\nprintf 'Media size: 1073741824\\n'\n",
        "affinfo": "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo affinfo fake-1.0; exit 0; fi\nprintf 'Media size: 1073741824\\n'\n",
        "qemu-img": """#!/bin/sh
if [ "$1" = "--version" ]; then echo "qemu-img fake-1.0"; exit 0; fi
printf 'image: fake\\nfile format: qcow2\\nvirtual size: 10 GiB (10737418240 bytes)\\n'
""",
        "bulk_extractor": """#!/bin/sh
if [ "$1" = "--version" ]; then echo "bulk_extractor fake-1.0"; exit 0; fi
out=""
while [ $# -gt 0 ]; do if [ "$1" = "-o" ]; then out="$2"; shift 2; else shift; fi; done
mkdir -p "$out"
printf 'a@b.c\\nd@e.f\\n' > "$out/email.txt"
""",
    }
    for name, body in scripts.items():
        script = bindir / name
        script.write_text(body)
        script.chmod(0o755)


def read_csv(path: Path):
    import csv
    with path.open(encoding="utf-8-sig", newline="") as fh:
        return list(csv.DictReader(fh))


class DiskStageFakeTools(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.bindir = self.root / "bin"
        self.icat_log = self.root / "icat.log"
        make_fake_tools(self.bindir, self.icat_log)
        self.env_patch = unittest.mock.patch.dict(os.environ, {"PATH": str(self.bindir)})
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)
        self.src = self.root / "src"
        self.src.mkdir()
        self.out = self.root / "out"
        self.unzip = self.root / "unzip"
        self.image = self.src / "host1.raw"
        self.image.write_bytes(b"\x00" * 1024)

    def tearDown(self):
        self.tmp.cleanup()

    def report(self, name="host1", image=None):
        return {**queued_report(name), "source": str(image or self.image), "archive": (image or self.image).name}

    def test_allowlist(self):
        for ok in ["/etc/passwd", "etc/shadow", "/home/cbravo/.bash_history",
                   "home/cbravo/.zsh_history", "Windows/System32/config/SAM", "$MFT", "var/log/syslog"]:
            self.assertTrue(mill.is_allowlisted(ok), ok)
        for no in ["/bin/ls", "etc/hostname", "home/cbravo/.ssh/id_rsa", "var/log/app.log", "root/.zsh_history"]:
            self.assertFalse(mill.is_allowlisted(no), no)

    def test_parse_mmls_real_tsk_output(self):
        # Captured from real Sleuth Kit 4.12.1 mmls on the ext4 smoke
        # fixture (slot "002:", CHS column "000:000"). Meta/Unallocated
        # rows must not become partitions.
        text = """DOS Partition Table
Offset Sector: 0
Units are in 512-byte sectors

      Slot      Start        End          Length       Description
000:  Meta      0000000000   0000000000   0000000001   Primary Table (#0)
001:  -------   0000000000   0000002047   0000002048   Unallocated
002:  000:000   0000002048   0000032767   0000030720   Linux (0x83)
"""
        rows = mill.parse_mmls(text)
        self.assertEqual(rows, [{"partition": "002", "offset": "0000002048",
                                 "length": "0000030720", "desc": "Linux (0x83)",
                                 "flags": ""}])

    def test_parse_fls_real_tsk_output(self):
        # Captured from real Sleuth Kit 4.12.1 `fls -r -p -l` on the
        # ext4 smoke fixture: path first, four dates, then size/uid/gid.
        text = ("r/r 17:\thome/cbravo/.bash_history\t2026-12-24 08:27:25 (UTC)\t"
                "2026-12-24 08:27:25 (UTC)\t2026-12-24 08:27:25 (UTC)\t"
                "2026-12-24 08:27:25 (UTC)\t15\t10000\t10000\n"
                "*r/r 18:\tplanted.txt\t2026-12-24 08:27:25 (UTC)\t"
                "2026-12-24 08:27:25 (UTC)\t2026-12-24 08:27:25 (UTC)\t"
                "2026-12-24 08:27:25 (UTC)\t23\t10000\t10000\n")
        rows = mill.parse_fls(text)
        self.assertEqual(rows[0]["path"], "home/cbravo/.bash_history")
        self.assertEqual(rows[0]["inode"], "17")
        self.assertEqual(rows[0]["size"], "15")
        self.assertEqual(rows[0]["mtime"], "2026-12-24 08:27:25 (UTC)")
        self.assertEqual(rows[0]["deleted"], "false")
        self.assertEqual(rows[1]["path"], "planted.txt")
        self.assertEqual(rows[1]["size"], "23")
        self.assertEqual(rows[1]["deleted"], "true")

    def test_parse_fls_deleted_and_dates(self):
        rows = mill.parse_fls("*r/r 14:0.0:0:0:0 2048 Thu Jan  1 00:00:00 1970 /var/log/auth.log\n")
        self.assertEqual(rows[0]["deleted"], "true")
        self.assertEqual(rows[0]["inode"], "14")
        self.assertEqual(rows[0]["mtime"], "Thu Jan  1 00:00:00 1970")

    def test_disk_round_trip_allowlist(self):
        marker = mill.process_disk(self.report(), self.src, self.out, self.unzip)
        self.assertEqual(marker["status"], "ok", marker)
        self.assertEqual(marker["stages"], {"image_probe": "success", "sleuth_kit": "success",
                                            "plaso_timeline": "skipped"})
        self.assertIn("plaso_missing", marker["flags"])
        self.assertFalse((self.out / "host1" / "plaso.csv").exists())
        probe = read_csv(self.out / "host1" / "image_probe.csv")
        self.assertEqual(probe[0]["format"], "raw")
        self.assertEqual(probe[0]["media_size"], "1073741824")
        self.assertEqual(probe[0]["sector_size"], "512")
        self.assertEqual(read_csv(self.out / "host1" / "partitions.csv")[0]["offset"], "0000002048")
        self.assertEqual(read_csv(self.out / "host1" / "filesystems.csv")[0]["filesystem_type"], "EXT4")
        fls = read_csv(self.out / "host1" / "fls.csv")
        self.assertEqual({r["path"] for r in fls},
                         {"/etc/passwd", "/bin/ls", "/var/log/auth.log", "/home/cbravo/.bash_history"})
        # Allowlist enforcement: passwd/auth.log/history icat'd, bin/ls never.
        logged = self.icat_log.read_text()
        self.assertIn(" 12", logged)
        self.assertIn(" 14", logged)
        self.assertIn(" 15", logged)
        self.assertNotIn(" 13", logged)
        self.assertEqual((self.unzip / "host1" / "tsk" / "etc" / "passwd").read_text().strip(),
                         "root:x:0:0:root:/root:/bin/bash")
        self.assertFalse((self.unzip / "host1" / "tsk" / "bin" / "ls").exists())
        manifest = read_csv(self.out / "host1" / "tsk_extract_manifest.csv")
        self.assertEqual({r["path"] for r in manifest}, {"/etc/passwd", "/var/log/auth.log", "/home/cbravo/.bash_history"})
        import hashlib
        self.assertEqual(manifest[0]["sha256"], hashlib.sha256(
            (self.unzip / "host1" / "tsk" / "etc" / "passwd").read_bytes()).hexdigest())
        self.assertTrue((self.out / "host1.linux.COMPLETE").is_file())
        self.assertFalse((self.out / "host1" / "bulk_extractor.csv").exists())

    def test_bulk_only_with_flag(self):
        marker = mill.process_disk(self.report(), self.src, self.out, self.unzip, bulk=True)
        self.assertEqual(marker["stages"]["bulk_extractor"], "success")
        rows = read_csv(self.out / "host1" / "bulk_extractor.csv")
        self.assertEqual(rows[0]["count"], "2")

    def test_image_probe_failure_skips_disk(self):
        bad = self.bindir / "img_stat"
        bad.write_text("#!/bin/sh\nexit 1\n")
        bad.chmod(0o755)
        marker = mill.process_disk(self.report(), self.src, self.out, self.unzip)
        self.assertEqual(marker["status"], "failed")
        self.assertEqual(marker["stages"], {"image_probe": "failed"})
        self.assertFalse((self.out / "host1" / "partitions.csv").exists())

    def test_qemu_dispatch_by_magic(self):
        qcow = self.src / "host1.qcow2"
        qcow.write_bytes(b"QFI\xfb" + b"\x00" * 32)
        marker = mill.process_disk(self.report(image=qcow), self.src, self.out, self.unzip)
        self.assertEqual(marker["status"], "ok", marker)
        probe = read_csv(self.out / "host1" / "image_probe.csv")
        self.assertEqual((probe[0]["format"], probe[0]["tool"]), ("qcow2", "qemu-img"))
        self.assertEqual(probe[0]["media_size"], "10737418240")

    def test_cli_disk_round_trip(self):
        self.out.mkdir(parents=True)
        (self.out / "host1").mkdir()
        (self.out / "host1" / ".COMPLETE").write_text(json.dumps(self.report()))
        r = run_cli("--source", str(self.src), "--out", str(self.out),
                    "--unzip", str(self.unzip), env={"PATH": str(self.bindir)})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        payload = json.loads(r.stdout)
        self.assertEqual(payload["processed"][0]["status"], "ok")
        self.assertTrue((self.out / "host1.linux.COMPLETE").is_file())
        # Second run: done marker excludes it.
        r2 = run_cli("--source", str(self.src), "--out", str(self.out),
                     "--unzip", str(self.unzip), env={"PATH": str(self.bindir)})
        self.assertEqual(json.loads(r2.stdout)["count"], 0)


def make_fake_vol(bindir: Path, vol_log: Path) -> None:
    bindir.mkdir(parents=True, exist_ok=True)
    script = bindir / "vol"
    # OS is keyed by the image filename (linux.mem / windows.mem / mac.mem);
    # everything else is an unknown OS. malfind always fails (partial plugin
    # failure must not fail the stage). Every invocation is logged.
    script.write_text(f"""#!/bin/sh
if [ "$1" = "--version" ]; then echo "vol fake-1.0"; exit 0; fi
echo "$@" >> "{vol_log}"
img=""; plugin=""
while [ $# -gt 0 ]; do case "$1" in -f) img="$2"; shift 2;; --output=json) shift;; *) plugin="$1"; shift;; esac; done
case "$plugin" in
  windows.info) case "$img" in *windows*) printf '[{{"Build": "19041", "MachineType": "AMD64", "NtBuildNumber": 19041}}]\\n';; *) exit 1;; esac;;
  linux.info) case "$img" in *linux*) printf '[{{"arch": "Intel64", "kernel_version": "5.15.0", "os_name": "Ubuntu"}}]\\n';; *) exit 1;; esac;;
  mac.info) case "$img" in *mac*) printf '[{{"arch": "ARM64", "build": "22G83"}}]\\n';; *) exit 1;; esac;;
  *.Malfind) exit 1;;
  *.PsList) printf '[{{"PID": 1, "Process": "init", "Parent": {{"PID": 0}}, "Threads": [1, 2]}}]\\n';;
  *) printf '[{{"PID": 1, "LocalPort": 80, "Plugin": "%s"}}]\\n' "$plugin";;
esac
""")
    script.chmod(0o755)


class MemoryStageFakeVol(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.bindir = self.root / "bin"
        self.vol_log = self.root / "vol.log"
        make_fake_vol(self.bindir, self.vol_log)
        self.env_patch = unittest.mock.patch.dict(os.environ, {"PATH": str(self.bindir)})
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)
        self.src = self.root / "src"
        self.src.mkdir()
        self.out = self.root / "out"

    def tearDown(self):
        self.tmp.cleanup()

    def report(self, name, image):
        return {**queued_report(name, "memory_image"), "source": str(image), "archive": image.name}

    def image(self, name):
        p = self.src / name
        p.write_bytes(b"\\x00" * 1024)
        return p

    def test_flatten_json_nested_and_lists(self):
        flat = mill.flatten_json({"a": {"b": 1}, "c": [10, 20], "d": None})
        self.assertEqual(flat, {"a_b": 1, "c_0": 10, "c_1": 20, "d": ""})

    def test_probe_order_and_linux_plugin_set(self):
        marker = mill.process_memory(self.report("linux1", self.image("linux1.mem")), self.src, self.out)
        self.assertEqual(marker["status"], "ok", marker)
        self.assertEqual(marker["stages"], {"volatility": "success"})
        self.assertIn("volatility_plugin_failed:linux.malfind.Malfind", marker["flags"])
        probe = read_csv(self.out / "linux1" / "memory_probe.csv")
        self.assertEqual((probe[0]["os"], probe[0]["build"], probe[0]["arch"]),
                         ("linux", "5.15.0", "Intel64"))
        self.assertEqual(probe[0]["probe_plugin"], "linux.info")
        logged = self.vol_log.read_text().splitlines()
        # windows probed first, then linux; mac never probed.
        self.assertIn("windows.info", logged[0])
        self.assertIn("linux.info", logged[1])
        self.assertNotIn("mac.info", " ".join(logged))
        for plugin in mill.VOL_PLUGINS["linux"]:
            if plugin.endswith("Malfind"):
                self.assertFalse((self.out / "linux1" / f"{plugin}.csv").exists(), plugin)
            else:
                self.assertTrue((self.out / "linux1" / f"{plugin}.csv").is_file(), plugin)
        self.assertFalse((self.out / "linux1" / "windows.pslist.PsList.csv").exists())
        rows = read_csv(self.out / "linux1" / "linux.pslist.PsList.csv")
        self.assertEqual((rows[0]["PID"], rows[0]["Parent_PID"], rows[0]["Threads_0"]), ("1", "0", "1"))

    def test_windows_probe_first_and_mac_probe(self):
        marker = mill.process_memory(self.report("win1", self.image("windows1.mem")), self.src, self.out)
        self.assertEqual(marker["status"], "ok", marker)
        probe = read_csv(self.out / "win1" / "memory_probe.csv")
        self.assertEqual((probe[0]["os"], probe[0]["build"], probe[0]["arch"]),
                         ("windows", "19041", "AMD64"))
        self.assertEqual(self.vol_log.read_text().splitlines()[0].split()[-1], "windows.info")
        self.assertTrue((self.out / "win1" / "windows.netstat.Netstat.csv").is_file())
        marker2 = mill.process_memory(self.report("mac1", self.image("mac1.mem")), self.src, self.out)
        self.assertEqual(marker2["status"], "ok", marker2)
        probe2 = read_csv(self.out / "mac1" / "memory_probe.csv")
        self.assertEqual((probe2[0]["os"], probe2[0]["build"], probe2[0]["arch"]),
                         ("mac", "22G83", "ARM64"))
        self.assertTrue((self.out / "mac1" / "mac.lsof.Lsof.csv").is_file())

    def test_all_probes_fail_unknown_os(self):
        marker = mill.process_memory(self.report("unk1", self.image("unknown1.mem")), self.src, self.out)
        self.assertEqual(marker["status"], "failed")
        self.assertEqual(marker["stages"], {"volatility": "failed"})
        self.assertIn("unknown_os", marker["flags"])
        probe = read_csv(self.out / "unk1" / "memory_probe.csv")
        self.assertEqual(probe[0]["os"], "unknown")
        self.assertEqual(sorted(self.vol_log.read_text().splitlines()),
                         sorted([f"-f {self.src}/unknown1.mem --output=json windows.info",
                                 f"-f {self.src}/unknown1.mem --output=json linux.info",
                                 f"-f {self.src}/unknown1.mem --output=json mac.info"]))
        self.assertFalse(list((self.out / "unk1").glob("*.csv"))[1:])

    def test_missing_vol_skipped(self):
        empty = self.root / "empty"
        empty.mkdir()
        with unittest.mock.patch.dict(os.environ, {"PATH": str(empty)}):
            marker = mill.process_memory(self.report("novol", self.image("linux1.mem")), self.src, self.out)
        self.assertEqual(marker["stages"], {"volatility": "skipped"})
        self.assertIn("vol_missing", marker["flags"])
        self.assertEqual(read_csv(self.out / "novol" / "memory_probe.csv")[0]["os"], "")

    def test_cli_memory_round_trip(self):
        self.out.mkdir(parents=True)
        (self.out / "linux1").mkdir()
        (self.out / "linux1" / ".COMPLETE").write_text(
            json.dumps(self.report("linux1", self.image("linux1.mem"))))
        r = run_cli("--source", str(self.src), "--out", str(self.out), env={"PATH": str(self.bindir)})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(json.loads(r.stdout)["processed"][0]["status"], "ok")
        self.assertTrue((self.out / "linux1.linux.COMPLETE").is_file())
        self.assertTrue((self.out / "linux1" / "memory_probe.csv").is_file())
        r2 = run_cli("--source", str(self.src), "--out", str(self.out), env={"PATH": str(self.bindir)})
        self.assertEqual(json.loads(r2.stdout)["count"], 0)


PLASO_CSV = b"date,time,timezone,source,source_long,desc\n2026-01-01,00:00:00,UTC,auth.log,auth.log,Accepted password for cbravo\n"


def make_fake_plaso(bindir: Path, plaso_log: Path) -> None:
    bindir.mkdir(parents=True, exist_ok=True)
    # log2timeline: records the invocation, writes a marker storage file
    # (fails for inputs whose path contains "bad"). psort: requires the
    # storage file, then writes PLASO_CSV verbatim to the -w path.
    (bindir / "log2timeline").write_text(f"""#!/bin/sh
if [ "$1" = "--version" ]; then echo "log2timeline fake-1.0"; exit 0; fi
echo "log2timeline $@" >> "{plaso_log}"
storage=""; input=""
while [ $# -gt 0 ]; do case "$1" in --storage-file) storage="$2"; shift 2;; *) input="$1"; shift;; esac; done
case "$input" in *bad*) exit 1;; esac
printf 'STORAGE:%s\\n' "$input" > "$storage"
""")
    (bindir / "log2timeline").chmod(0o755)
    (bindir / "psort").write_text(f"""#!/bin/sh
if [ "$1" = "--version" ]; then echo "psort fake-1.0"; exit 0; fi
echo "psort $@" >> "{plaso_log}"
out=""; storage=""
while [ $# -gt 0 ]; do case "$1" in -w) out="$2"; shift 2;; -o) shift 2;; *) storage="$1"; shift;; esac; done
[ -f "$storage" ] || exit 1
printf 'date,time,timezone,source,source_long,desc\\n2026-01-01,00:00:00,UTC,auth.log,auth.log,Accepted password for cbravo\\n' > "$out"
""")
    (bindir / "psort").chmod(0o755)


class PlasoStageFakeTools(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.bindir = self.root / "bin"
        self.plaso_log = self.root / "plaso.log"
        make_fake_tools(self.bindir, self.root / "icat.log")
        make_fake_plaso(self.bindir, self.plaso_log)
        self.env_patch = unittest.mock.patch.dict(os.environ, {"PATH": str(self.bindir)})
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)
        self.src = self.root / "src"
        self.src.mkdir()
        self.out = self.root / "out"
        self.unzip = self.root / "unzip"
        self.image = self.src / "host1.raw"
        self.image.write_bytes(b"\x00" * 1024)

    def tearDown(self):
        self.tmp.cleanup()

    def report(self, name="host1", image=None):
        return {**queued_report(name), "source": str(image or self.image),
                "archive": (image or self.image).name}

    def test_plaso_success_order_and_verbatim(self):
        marker = mill.process_disk(self.report(), self.src, self.out, self.unzip)
        self.assertEqual(marker["status"], "ok", marker)
        self.assertEqual(marker["stages"]["plaso_timeline"], "success")
        self.assertEqual(marker["tool_versions"]["log2timeline"], "log2timeline fake-1.0")
        self.assertEqual(marker["tool_versions"]["psort"], "psort fake-1.0")
        # Preserved verbatim: exactly what the fake psort wrote.
        self.assertEqual((self.out / "host1" / "plaso.csv").read_bytes(), PLASO_CSV)
        lines = self.plaso_log.read_text().splitlines()
        self.assertTrue(lines[0].startswith("log2timeline --storage-file "), lines)
        self.assertTrue(lines[1].startswith("psort -o csv -w "), lines)
        storage = lines[0].split()[2]
        self.assertTrue(lines[0].endswith(str(self.image)), lines[0])
        self.assertEqual(lines[1].split()[-1], storage)
        self.assertEqual(lines[1].split()[4], str(self.out / "host1" / "plaso.csv"))
        self.assertFalse(Path(storage).exists())  # temp storage cleaned up

    def test_plaso_dir_input(self):
        extract = self.root / "extract"
        (extract / "var" / "log").mkdir(parents=True)
        (extract / "var" / "log" / "auth.log").write_text("fake auth log\n")
        coll = self.out / "uac1"
        status, flags = mill.plaso(extract, coll, {})
        self.assertEqual((status, flags), ("success", []))
        self.assertEqual((coll / "plaso.csv").read_bytes(), PLASO_CSV)
        self.assertIn(str(extract), self.plaso_log.read_text())

    def test_plaso_missing_skipped_never_blocks(self):
        # TSK fakes only (no plaso binaries on PATH).
        tsk_only = self.root / "tsk-bin"
        make_fake_tools(tsk_only, self.root / "icat2.log")
        with unittest.mock.patch.dict(os.environ, {"PATH": str(tsk_only)}):
            marker = mill.process_disk(self.report(), self.src, self.out, self.unzip)
        self.assertEqual(marker["status"], "ok", marker)
        self.assertEqual(marker["stages"]["plaso_timeline"], "skipped")
        self.assertIn("plaso_missing", marker["flags"])
        self.assertFalse((self.out / "host1" / "plaso.csv").exists())
        # Direct call with an empty PATH: same skip, no crash.
        empty = self.root / "empty"
        empty.mkdir()
        with unittest.mock.patch.dict(os.environ, {"PATH": str(empty)}):
            self.assertEqual(mill.plaso(self.image, self.out / "direct", {}),
                             ("skipped", ["plaso_missing"]))

    def test_plaso_log2timeline_failure_never_blocks(self):
        bad = self.src / "bad1.raw"
        bad.write_bytes(b"\x00" * 1024)
        marker = mill.process_disk(self.report("bad1", bad), self.src, self.out, self.unzip)
        self.assertEqual(marker["status"], "ok", marker)  # disk stages fine
        self.assertEqual(marker["stages"]["plaso_timeline"], "failed")
        self.assertIn("plaso_failed", marker["flags"])
        self.assertFalse((self.out / "bad1" / "plaso.csv").exists())
        self.assertNotIn("\npsort", "\n" + self.plaso_log.read_text())

    def test_plaso_psort_failure_no_partial(self):
        bad_psort = self.bindir / "psort"
        bad_psort.write_text("#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then echo psort fake-1.0; exit 0; fi\n"
                             "echo partial > \"$4\" 2>/dev/null || true\nexit 1\n")
        bad_psort.chmod(0o755)
        status, flags = mill.plaso(self.image, self.out / "psortfail", {})
        self.assertEqual((status, flags), ("failed", ["plaso_failed"]))
        self.assertFalse((self.out / "psortfail" / "plaso.csv").exists())

    def test_plaso_disabled(self):
        marker = mill.process_disk(self.report(), self.src, self.out, self.unzip,
                                   plaso_enabled=False)
        self.assertNotIn("plaso_timeline", marker["stages"])
        self.assertFalse((self.out / "host1" / "plaso.csv").exists())
        self.assertFalse(self.plaso_log.exists())

    def test_cli_disk_plaso_and_no_plaso(self):
        def run(out_dir, extra=()):
            out_dir.mkdir(parents=True)
            (out_dir / "host1").mkdir()
            (out_dir / "host1" / ".COMPLETE").write_text(json.dumps(self.report()))
            return run_cli("--source", str(self.src), "--out", str(out_dir),
                           "--unzip", str(self.unzip), *extra,
                           env={"PATH": str(self.bindir)})

        r = run(self.root / "out1")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(json.loads(r.stdout)["processed"][0]["stages"]["plaso_timeline"],
                         "success")
        self.assertEqual((self.root / "out1" / "host1" / "plaso.csv").read_bytes(), PLASO_CSV)
        r2 = run(self.root / "out2", ("--no-plaso",))
        self.assertEqual(r2.returncode, 0, r2.stdout + r2.stderr)
        self.assertNotIn("plaso_timeline",
                         json.loads(r2.stdout)["processed"][0]["stages"])
        self.assertFalse((self.root / "out2" / "host1" / "plaso.csv").exists())


if __name__ == "__main__":
    unittest.main()
