import importlib.util, json, tempfile
from pathlib import Path
import unittest
spec = importlib.util.spec_from_file_location("mill", Path(__file__).with_name("ftp_5_0.py"))
assert spec is not None and spec.loader is not None
mill = importlib.util.module_from_spec(spec); spec.loader.exec_module(mill)
CASES = json.loads((Path(__file__).resolve().parents[1] / "fixtures" / "classify-cases.json").read_text())

class Conformance(unittest.TestCase):
    def test_classify_matches_fixtures(self):
        with tempfile.TemporaryDirectory() as tmp:
            for case in CASES:
                root = Path(tmp) / case["name"].replace(".zip", "")
                for p in case["paths"]:
                    f = root / p; f.parent.mkdir(parents=True, exist_ok=True)
                    if p in case.get("head", {}):
                        f.write_bytes(case["head"][p].encode("latin-1"))
                    elif p in case.get("foot", {}):
                        # 512-byte header block, then the exact 512-byte footer
                        # block with its cookie at the block's first bytes.
                        f.write_bytes(b"\x00" * 512 + case["foot"][p].encode("latin-1").ljust(512, b"\x00"))
                    else:
                        f.write_text(case["tree"].get(p, "x"), encoding="utf-8")
                with self.subTest(name=case["name"]):
                    kind, flags = mill.classify_with_flags(root, case["name"])
                    self.assertEqual(kind, case["kind"])
                    self.assertEqual(sorted(flags), sorted(case.get("flags", [])))
                    plan = mill.plan_stages(case["kind"])
                    self.assertEqual(plan["digest"], "run")
                    self.assertEqual(plan["json_csv"] == "run", case["kind"] == "velo_windows")
                    if case["kind"] in ("disk_image", "memory_image"):
                        self.assertEqual(plan["image_probe"], "queued")
                    if case["kind"].startswith("cloud_"):
                        self.assertEqual(plan["cloud_jsonl"], "run")

    def test_probe_header_footer(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "x.vhd"
            p.write_bytes(b"head" + b"\x00" * 508 + b"conectix" + b"\x00" * 504)
            self.assertEqual(mill.probe_header(p, 512), b"head" + b"\x00" * 508)
            self.assertTrue(mill.probe_footer(p).startswith(b"conectix"))
            self.assertEqual(mill.probe_file(p), ("disk_image", []))

    def test_raw_has_no_magic(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "host.raw"
            p.write_bytes(b"\x00" * 64)
            self.assertEqual(mill.probe_file(p), ("disk_image", ["image_probe_required"]))

if __name__ == "__main__":
    unittest.main()
