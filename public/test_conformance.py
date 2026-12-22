import importlib.util, json
from pathlib import Path
import unittest
spec = importlib.util.spec_from_file_location("mill", Path(__file__).with_name("ftp_5_0.py"))
assert spec is not None and spec.loader is not None
mill = importlib.util.module_from_spec(spec); spec.loader.exec_module(mill)
CASES = json.loads((Path(__file__).resolve().parents[1] / "fixtures" / "classify-cases.json").read_text())

class Conformance(unittest.TestCase):
    def test_classify_matches_fixtures(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            for case in CASES:
                root = Path(tmp) / case["name"].replace(".zip", "")
                for p in case["paths"]:
                    f = root / p; f.parent.mkdir(parents=True, exist_ok=True)
                    f.write_text(case["tree"].get(p, "x"), encoding="utf-8")
                with self.subTest(name=case["name"]):
                    self.assertEqual(mill.classify(root, case["name"]), case["kind"])
                    plan = mill.plan_stages(case["kind"])
                    self.assertEqual(plan["digest"], "run")
                    self.assertEqual(plan["json_csv"] == "run", case["kind"] == "velo_windows")

if __name__ == "__main__":
    unittest.main()
