"""Cloud log classification and parsers (plan 7, task 4.1).

One synthetic fixture per provider; all accounts fictional, actor cbravo.
"""
import csv
import gzip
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
UA = "TestAgent/1.0 (fictional)"


def aws_record(**over):
    rec = {
        "eventVersion": "1.08", "userIdentity": {"type": "AssumedRole",
            "arn": "arn:aws:sts::123456789012:assumed-role/Fictional/cbravo",
            "accountId": "123456789012", "principalId": "AIDEXAMPLE"},
        "eventTime": "2026-12-23T10:00:00Z", "eventSource": "ec2.amazonaws.com",
        "eventName": "RunInstances", "awsRegion": "us-east-1",
        "sourceIPAddress": IP, "userAgent": UA,
        "requestParameters": {"instanceType": "t3.micro"},
    }
    rec.update(over)
    return rec


def gcp_record(**over):
    rec = {
        "logName": "projects/fictional-project/logs/cloudaudit.googleapis.com%2Fdata_access",
        "resource": {"type": "cloud_storage_bucket", "labels": {"bucket_name": "fictional-bucket"}},
        "timestamp": "2026-12-23T11:00:00Z", "severity": "NOTICE",
        "protoPayload": {
            "serviceName": "storage.googleapis.com",
            "methodName": "google.storage.v1.Storage.CreateBucket",
            "authenticationInfo": {"principalEmail": "cbravo@example.test"},
            "requestMetadata": {"callerIp": IP, "callerSuppliedUserAgent": UA},
            "request": {"name": "fictional-bucket"},
        },
    }
    rec.update(over)
    return rec


def azure_record(**over):
    rec = {
        "time": "2026-12-23T12:00:00Z", "operationName": "Microsoft.Compute/virtualMachines/write",
        "caller": "cbravo@example.test", "resourceGroupName": "rg-fictional",
        "correlationId": "11111111-2222-3333-4444-555555555555",
        "properties": {"ipAddress": IP, "userAgent": UA, "statusCode": "Success"},
    }
    rec.update(over)
    return rec


def entra_record(**over):
    rec = {
        "id": "66666666-7777-8888-9999-000000000000",
        "createdDateTime": "2026-12-23T13:00:00Z",
        "userPrincipalName": "cbravo@example.test", "appId": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
        "appDisplayName": "Fictional App", "ipAddress": IP, "userAgent": UA,
        "status": {"errorCode": 0, "failureReason": ""},
    }
    rec.update(over)
    return rec


def m365_record(**over):
    rec = {
        "CreationTime": "2026-12-23T14:00:00Z", "RecordType": 1, "UserType": 0,
        "UserId": "cbravo@example.test", "Operation": "UserLoggedIn",
        "Workload": "AzureActiveDirectory", "ClientIP": IP, "UserAgent": UA,
        "ResultStatus": "Success",
    }
    rec.update(over)
    return rec


def write(path: Path, data, gz=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, (dict, list)):
        raw = json.dumps(data).encode()
    elif isinstance(data, str):
        raw = data.encode()
    else:
        raw = data
    if gz:
        with gzip.open(path, "wb") as fh:
            fh.write(raw)
    else:
        path.write_bytes(raw)
    return path


def parse_one(tmp, name, data, gz=False):
    p = write(Path(tmp) / name, data, gz=gz)
    rows, flags = mill.parse_cloud(p)
    return p, rows, flags


class CloudDetect(unittest.TestCase):
    def test_detect_each_json_shape(self):
        with tempfile.TemporaryDirectory() as tmp:
            cases = [
                ("aws.json", {"Records": [aws_record()]}, "cloud_aws"),
                ("gcp.jsonl", json.dumps(gcp_record()) + "\n", "cloud_gcp"),
                ("azure.json", [azure_record()], "cloud_azure"),
                ("entra.json", [entra_record()], "cloud_azure"),
                ("m365.jsonl", json.dumps(m365_record()) + "\n", "cloud_m365"),
            ]
            for name, data, kind in cases:
                p = write(Path(tmp) / name, data)
                self.assertEqual(mill.cloud_detect(p), kind, name)

    def test_detect_from_bytes_and_first_record(self):
        self.assertEqual(mill.cloud_detect(json.dumps({"Records": []}).encode()), "cloud_aws")
        self.assertEqual(mill.cloud_detect(b'{"protoPayload": {}}'), "cloud_gcp")
        self.assertIsNone(mill.cloud_detect(b"hello world"))
        self.assertEqual(mill.cloud_detect(b"", first_record={"eventSource": "x", "eventName": "y"}), "cloud_aws")

    def test_gzip_first_member_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "trail.json.gz"
            with gzip.open(p, "wb") as fh:
                fh.write(json.dumps({"Records": [aws_record()]}).encode())
            # Second member must be ignored by detection (and by parsing).
            with gzip.open(p, "ab") as fh:
                fh.write(json.dumps({"protoPayload": {}}).encode())
            self.assertEqual(mill.cloud_detect(p), "cloud_aws")
            rows, flags = mill.parse_cloud(p)
            self.assertEqual(flags, [])
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["source"], "aws")

    def test_csv_header_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            headers = {
                "aws.csv": "eventTime,eventSource,eventName,userIdentity,sourceIPAddress,userAgent\n",
                "azure.csv": "TimeGenerated,OperationName,Caller,Properties\n",
                "entra.csv": "createdDateTime,userPrincipalName,appId,appDisplayName,ipAddress,userAgent\n",
                "m365.csv": "CreationTime,Workload,Operation,UserId,ClientIP,UserAgent\n",
                "gcp.csv": "timestamp,serviceName,methodName,principalEmail,callerIp,userAgent\n",
            }
            kinds = {"aws.csv": "cloud_aws", "azure.csv": "cloud_azure",
                     "entra.csv": "cloud_azure", "m365.csv": "cloud_m365", "gcp.csv": "cloud_gcp"}
            for name, header in headers.items():
                p = write(Path(tmp) / name, header)
                self.assertEqual(mill.cloud_detect(p), kinds[name], name)

    def test_unknown_format_is_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = write(Path(tmp) / "x.json", '{"hello": "world"}\n')
            self.assertIsNone(mill.cloud_detect(p))


class ParseCloud(unittest.TestCase):
    def assert_schema(self, row):
        self.assertEqual(tuple(row), mill.CLOUD_FIELDS)
        for v in row.values():
            self.assertIsInstance(v, str)

    def test_aws_cloudtrail(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, rows, flags = parse_one(tmp, "trail.json", {"Records": [aws_record()]})
            self.assertEqual(flags, [])
            self.assertEqual(len(rows), 1)
            r = rows[0]; self.assert_schema(r)
            self.assertEqual((r["timestamp"], r["source"], r["service"], r["event"]),
                             ("2026-12-23T10:00:00Z", "aws", "ec2.amazonaws.com", "RunInstances"))
            self.assertIn("cbravo", r["actor"])
            self.assertEqual((r["src_ip"], r["user_agent"]), (IP, UA))
            self.assertIn("t3.micro", r["detail"])

    def test_gcp_proto_payload_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, rows, flags = parse_one(tmp, "gcp.jsonl", json.dumps(gcp_record()) + "\n")
            self.assertEqual(flags, [])
            self.assertEqual(len(rows), 1)
            r = rows[0]
            self.assertEqual((r["source"], r["service"], r["event"], r["actor"], r["src_ip"]),
                             ("gcp", "storage.googleapis.com",
                              "google.storage.v1.Storage.CreateBucket", "cbravo@example.test", IP))

    def test_azure_activity_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, rows, flags = parse_one(tmp, "azure.json", [azure_record()])
            self.assertEqual(flags, [])
            r = rows[0]
            self.assertEqual((r["source"], r["service"], r["event"], r["actor"], r["src_ip"], r["user_agent"]),
                             ("azure", "Microsoft.Compute",
                              "Microsoft.Compute/virtualMachines/write", "cbravo@example.test", IP, UA))

    def test_entra_signin_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, rows, flags = parse_one(tmp, "entra.json", [entra_record()])
            self.assertEqual(flags, [])
            r = rows[0]
            self.assertEqual((r["source"], r["event"], r["actor"], r["src_ip"], r["user_agent"]),
                             ("entra", "signIn", "cbravo@example.test", IP, UA))

    def test_m365_audit_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, rows, flags = parse_one(tmp, "m365.jsonl", json.dumps(m365_record()) + "\n")
            self.assertEqual(flags, [])
            r = rows[0]
            self.assertEqual((r["source"], r["service"], r["event"], r["actor"], r["src_ip"]),
                             ("m365", "AzureActiveDirectory", "UserLoggedIn", "cbravo@example.test", IP))

    def test_m365_csv(self):
        with tempfile.TemporaryDirectory() as tmp:
            text = ("CreationTime,Workload,Operation,UserId,ClientIP,UserAgent,ResultStatus\n"
                    f"2026-12-23T14:00:00Z,AzureActiveDirectory,UserLoggedIn,cbravo@example.test,{IP},{UA},Success\n")
            _, rows, flags = parse_one(tmp, "m365.csv", text)
            self.assertEqual(flags, [])
            self.assertEqual(rows[0]["actor"], "cbravo@example.test")
            self.assertEqual(rows[0]["event"], "UserLoggedIn")
            self.assertEqual(rows[0]["src_ip"], IP)

    def test_azure_activity_csv_properties_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            props = json.dumps({"ipAddress": IP, "userAgent": UA}).replace('"', '""')
            text = ("TimeGenerated,OperationName,Caller,ResourceGroupName,Properties\n"
                    f'2026-12-23T12:00:00Z,Microsoft.Compute/virtualMachines/write,cbravo@example.test,rg-fictional,"{props}"\n')
            _, rows, flags = parse_one(tmp, "azure.csv", text)
            self.assertEqual(flags, [])
            self.assertEqual((rows[0]["source"], rows[0]["actor"], rows[0]["src_ip"], rows[0]["user_agent"]),
                             ("azure", "cbravo@example.test", IP, UA))

    def test_entra_csv(self):
        with tempfile.TemporaryDirectory() as tmp:
            text = ("createdDateTime,userPrincipalName,appId,appDisplayName,ipAddress,userAgent\n"
                    f"2026-12-23T13:00:00Z,cbravo@example.test,aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee,Fictional App,{IP},{UA}\n")
            _, rows, _ = parse_one(tmp, "entra.csv", text)
            self.assertEqual((rows[0]["source"], rows[0]["event"], rows[0]["actor"]),
                             ("entra", "signIn", "cbravo@example.test"))

    def test_gzipped_cloudtrail(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, rows, flags = parse_one(tmp, "trail.json.gz", {"Records": [aws_record()]}, gz=True)
            self.assertEqual(flags, [])
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["event"], "RunInstances")

    def test_detail_capped_at_4kib(self):
        with tempfile.TemporaryDirectory() as tmp:
            big = aws_record(requestParameters={"blob": "x" * 20000})
            _, rows, _ = parse_one(tmp, "trail.json", {"Records": [big]})
            self.assertLessEqual(len(rows[0]["detail"].encode()), mill.CLOUD_DETAIL_CAP)

    def test_unknown_format_flags_not_crash(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = write(Path(tmp) / "mystery.json", '{"hello": "world"}\n')
            rows, flags = mill.parse_cloud(p, Path(tmp) / "out")
            self.assertEqual(rows, [])
            self.assertIn("cloud_unrecognized", flags)
            out = Path(tmp) / "out" / "cloud_events.csv"
            self.assertTrue(out.is_file())
            with open(out, newline="") as fh:
                self.assertEqual(list(csv.DictReader(fh)), [])

    def test_tree_writes_cloud_events_csv(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "in"; root.mkdir()
            write(root / "trail.json", {"Records": [aws_record()]})
            write(root / "nested" / "gcp.jsonl", json.dumps(gcp_record()) + "\n")
            write(root / "junk.json", '{"nope": 1}\n')
            out = Path(tmp) / "out"
            rows, flags = mill.parse_cloud(root, out)
            self.assertEqual(sorted(r["source"] for r in rows), ["aws", "gcp"])
            self.assertIn("cloud_unrecognized", flags)
            with open(out / "cloud_events.csv", newline="") as fh:
                on_disk = list(csv.DictReader(fh))
            self.assertEqual(on_disk, rows)
            self.assertEqual(list(on_disk[0]), list(mill.CLOUD_FIELDS))


if __name__ == "__main__":
    unittest.main()
