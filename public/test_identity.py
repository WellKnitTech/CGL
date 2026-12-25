"""identity_logs (I6): Okta / Google Workspace / Entra directory audit.

Synthetic fixtures only; demo actor cbravo. Stdlib mill only.
"""
import csv
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("mill", Path(__file__).with_name("ftp_5_0.py"))
assert spec is not None and spec.loader is not None
mill = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mill)

IP = "203.0.113.10"


def okta_record(**over):
    rec = {
        "uuid": "11111111-2222-3333-4444-555555555555",
        "published": "2026-12-24T00:00:00Z",
        "eventType": "user.authentication.auth_via_password",
        "actor": {"id": "00u1", "type": "user", "displayName": "cbravo"},
        "target": [{"id": "00u1", "type": "user"}],
        "client": {"ipAddress": IP, "userAgent": {"product": "TestAgent"}},
        "outcome": {"result": "SUCCESS"},
        "access_token": "should-not-leak",
    }
    rec.update(over)
    return rec


def workspace_record(**over):
    rec = {
        "kind": "admin#reports:activity", "id": "1", "time": "2026-12-24T01:00:00Z",
        "actor": {"email": "cbravo@example.com", "uniqueId": "101"},
        "events": [{"type": "login", "parameters": [{"name": "ipAddress", "value": IP}]}],
        "resource": {"type": "USER", "id": "101"},
    }
    rec.update(over)
    return rec


def entra_record(**over):
    rec = {
        "id": "22222222-3333-4444-5555-666666666666",
        "activityDateTime": "2026-12-24T02:00:00Z",
        "activityDisplayName": "Add member to role",
        "operationName": "Add member to role",
        "initiatedBy": {"user": {"userPrincipalName": "cbravo@example.com", "id": "33333333-4444-5555-6666-777777777777"}},
        "targetResources": [{"userPrincipalName": "cbravo@example.com", "id": "33333333-4444-5555-6666-777777777777", "type": "User"}],
        "result": "success", "ipAddress": IP,
        "clientSecret": "should-not-leak",
    }
    rec.update(over)
    return rec


def write(path: Path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, (dict, list)):
        raw = json.dumps(data).encode()
    elif isinstance(data, str):
        raw = data.encode()
    else:
        raw = data
    path.write_bytes(raw)
    return path


def parse_one(tmp, name, data, collection="demo"):
    p = write(Path(tmp) / name, data)
    out = Path(tmp) / "out"
    rows, flags = mill.parse_identity(p, out, collection=collection)
    return p, rows, flags, out


class IdentityDetect(unittest.TestCase):
    def test_detect_each_json_shape(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, data in [("okta.jsonl", json.dumps(okta_record()) + "\n"),
                               ("workspace.json", workspace_record()),
                               ("entra.json", entra_record())]:
                p = write(Path(tmp) / name, data)
                self.assertEqual(mill.identity_detect(p), "identity_logs", name)
                self.assertEqual(mill.classify_loose_file(p)[0], "identity_logs", name)

    def test_detect_csv_headers(self):
        with tempfile.TemporaryDirectory() as tmp:
            headers = {
                "okta.csv": "published,eventType,actor.id,client.ipAddress,outcome.result\n",
                "entra.csv": "activityDateTime,activityDisplayName,initiatedBy.user.userPrincipalName,result,ipAddress\n",
                "workspace.csv": "time,actor.email,events.type,resource.id,events.ipAddress\n",
            }
            for name, header in headers.items():
                p = write(Path(tmp) / name, header)
                self.assertEqual(mill.identity_detect(p), "identity_logs", name)
                self.assertEqual(mill.classify_loose_file(p)[0], "identity_logs", name)

    def test_precedence_over_cloud_azure(self):
        # initiatedBy+operationName is identity, not cloud_azure.
        self.assertEqual(mill.identity_detect(json.dumps(entra_record()).encode()), "identity_logs")
        self.assertIsNone(mill.cloud_detect(json.dumps(entra_record()).encode()))
        self.assertIsNone(mill.cloud_detect(json.dumps(entra_record()).encode(), first_record=entra_record()))
        # operationName+caller alone stays cloud_azure.
        azure = {"time": "2026-12-24T00:00:00Z", "operationName": "Microsoft.Compute/virtualMachines/write",
                 "caller": "cbravo@example.com"}
        self.assertIsNone(mill.identity_detect(json.dumps(azure).encode()))
        self.assertEqual(mill.cloud_detect(json.dumps(azure).encode()), "cloud_azure")
        self.assertEqual(mill.cloud_detect(json.dumps(azure).encode(), first_record=azure), "cloud_azure")

    def test_plan_runs_identity_logs_only(self):
        plan = mill.plan_stages("identity_logs")
        self.assertEqual(plan["identity_logs"], "run")
        for stage in ("hayabusa", "recmd", "json_csv", "ez_tools", "cloud_jsonl",
                      "linux_common", "linux_logs", "synology_sqlite", "esxi_logs"):
            self.assertEqual(plan[stage], "skip", stage)


class ParseIdentity(unittest.TestCase):
    def assert_schema(self, row):
        self.assertEqual(tuple(row), mill.IDENTITY_FIELDS)
        for v in row.values():
            self.assertIsInstance(v, str)

    def test_okta_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, rows, flags, out = parse_one(tmp, "okta.jsonl", json.dumps(okta_record()) + "\n")
            self.assertEqual(flags, [])
            self.assertEqual(len(rows), 1)
            r = rows[0]; self.assert_schema(r)
            self.assertEqual((r["ts"], r["actor"], r["action"], r["target"], r["ip"], r["result"], r["source"]),
                             ("2026-12-24T00:00:00Z", "00u1", "user.authentication.auth_via_password",
                              "00u1", IP, "SUCCESS", "okta"))
            self.assertEqual((r["collection"], r["source_file"]), ("demo", "okta.jsonl"))
            self.assertTrue(r["sha256"])
            self.assertNotIn("should-not-leak", r["detail"])
            self.assertIn("[REDACTED]", r["detail"])
            with open(out / "identity_events.csv", newline="", encoding="utf-8") as fh:
                self.assertEqual(next(csv.reader(fh)), list(mill.IDENTITY_FIELDS))

    def test_workspace_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, rows, flags, _ = parse_one(tmp, "workspace.json", workspace_record())
            self.assertEqual(flags, [])
            r = rows[0]
            self.assertEqual((r["ts"], r["actor"], r["action"], r["target"], r["ip"], r["source"]),
                             ("2026-12-24T01:00:00Z", "cbravo@example.com", "login", "101", IP, "google_workspace"))

    def test_entra_json_array(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, rows, flags, _ = parse_one(tmp, "entra.json", [entra_record()])
            self.assertEqual(flags, [])
            r = rows[0]
            self.assertEqual((r["ts"], r["actor"], r["action"], r["target"], r["ip"], r["result"], r["source"]),
                             ("2026-12-24T02:00:00Z", "cbravo@example.com", "Add member to role",
                              "cbravo@example.com", IP, "success", "entra"))
            self.assertNotIn("should-not-leak", r["detail"])

    def test_okta_csv(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = ("published,eventType,actor.id,actor.type,client.ipAddress,client.userAgent,outcome.result,target.id,target.type,uuid\n"
                    f"2026-12-24T00:00:00Z,user.authentication.auth_via_password,00u1,user,{IP},TestAgent/1.0,SUCCESS,00u1,user,11111111-2222-3333-4444-555555555555\n")
            _, rows, flags, _ = parse_one(tmp, "okta.csv", data)
            self.assertEqual(flags, [])
            r = rows[0]
            self.assertEqual((r["ts"], r["actor"], r["action"], r["target"], r["ip"], r["result"], r["source"]),
                             ("2026-12-24T00:00:00Z", "00u1", "user.authentication.auth_via_password",
                              "00u1", IP, "SUCCESS", "okta"))

    def test_entra_csv(self):
        with tempfile.TemporaryDirectory() as tmp:
            import io
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["activityDateTime", "activityDisplayName", "initiatedBy.user.userPrincipalName",
                        "targetResources", "result", "ipAddress"])
            w.writerow(["2026-12-24T02:00:00Z", "Add member to role", "cbravo@example.com",
                        json.dumps([{"userPrincipalName": "cbravo@example.com",
                                     "id": "33333333-4444-5555-6666-777777777777"}]),
                        "success", IP])
            _, rows, flags, _ = parse_one(tmp, "entra.csv", buf.getvalue())
            self.assertEqual(flags, [])
            r = rows[0]
            self.assertEqual((r["ts"], r["actor"], r["action"], r["target"], r["ip"], r["result"], r["source"]),
                             ("2026-12-24T02:00:00Z", "cbravo@example.com", "Add member to role",
                              "cbravo@example.com", IP, "success", "entra"))

    def test_workspace_csv(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = ("time,actor.email,actor.uniqueId,events.type,resource.type,resource.id,events.ipAddress,events.result\n"
                    f"2026-12-24T01:00:00Z,cbravo@example.com,101,login,USER,101,{IP},success\n")
            _, rows, flags, _ = parse_one(tmp, "workspace.csv", data)
            self.assertEqual(flags, [])
            r = rows[0]
            self.assertEqual((r["ts"], r["actor"], r["action"], r["target"], r["ip"], r["result"], r["source"]),
                             ("2026-12-24T01:00:00Z", "cbravo@example.com", "login", "101", IP, "success", "google_workspace"))

    def test_detail_cap_and_secret_scrub(self):
        with tempfile.TemporaryDirectory() as tmp:
            rec = okta_record(note="x" * 9000, authorization="Bearer should-not-leak")
            _, rows, _, _ = parse_one(tmp, "okta.jsonl", json.dumps(rec) + "\n")
            self.assertLessEqual(len(rows[0]["detail"]), mill.IDENTITY_DETAIL_CAP)
            self.assertNotIn("should-not-leak", rows[0]["detail"])

    def test_unknown_and_malformed_flag_not_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, rows, flags, _ = parse_one(tmp, "x.json", '{"hello": "world"}\n')
            self.assertEqual(rows, [])
            self.assertEqual(flags, ["identity_unrecognized"])
            _, rows, flags, _ = parse_one(tmp, "bad.jsonl", json.dumps(okta_record()) + "\nnot-json\n")
            self.assertEqual(len(rows), 1)
            self.assertEqual(flags, ["identity_malformed"])

    def test_process_one_loose_okta(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "in"; unzip = Path(tmp) / "unzip"; out = Path(tmp) / "out"
            p = write(src / "okta.jsonl", json.dumps(okta_record()) + "\n")
            report = mill.process_one(p, unzip, out)
            self.assertEqual(report["kind"], "identity_logs")
            self.assertEqual(report["identity_rows"], 1)
            self.assertEqual(report["plan"]["identity_logs"], "run")
            self.assertTrue((out / "okta" / "identity_events.csv").is_file())
            self.assertFalse(unzip.exists() and any(unzip.iterdir()))


if __name__ == "__main__":
    unittest.main()
