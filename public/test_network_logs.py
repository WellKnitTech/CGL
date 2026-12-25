import csv, importlib.util, tempfile, unittest, zipfile
from pathlib import Path

spec = importlib.util.spec_from_file_location("mill", Path(__file__).with_name("ftp_5_0.py"))
assert spec is not None and spec.loader is not None
mill = importlib.util.module_from_spec(spec); spec.loader.exec_module(mill)

VPC = "2 123456789012 i-0123456789abcdef0 192.0.2.10 198.51.100.20 443 80 6 10 1000 1700000000 1700000060 ACCEPT OK\n"
ZEEK = ("#separator \\x09\n#set_separator ,\n#empty_field (empty)\n#unset_field -\n"
        "#path conn\n#fields ts uid id.orig_h id.orig_p id.resp_h id.resp_p proto service duration orig_bytes resp_bytes conn_state custom_field\n"
        "#types time string addr port addr port enum string interval count count string string\n"
        "1700000000.0 C1 192.0.2.10 443 198.51.100.20 80 tcp http 1.0 100 200 SF -\n"
        "#close 2023-11-14T22:13:20Z\n")


def read_csv(p):
    with open(p, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


class NetworkLogs(unittest.TestCase):
    def test_plan(self):
        for kind in ("network_flow", "zeek"):
            plan = mill.plan_stages(kind)
            self.assertEqual(plan["network_logs"], "run")
            for s in ("json_csv", "recmd", "hayabusa", "ez_tools", "linux_common", "linux_logs", "linux"):
                self.assertEqual(plan[s], "skip", f"{kind}:{s}")

    def test_vpc_text_malformed_counted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, dest = Path(tmp) / "in", Path(tmp) / "out"; root.mkdir(); dest.mkdir()
            (root / "vpc-flow.log").write_text(VPC + "garbage line\n" + VPC.replace("ACCEPT", "REJECT"), encoding="utf-8")
            counts = mill.parse_network_logs(root, dest, "network_flow", "coll1")
            self.assertEqual(counts, {"flow_rows": 2, "zeek_rows": 0, "malformed": 1})
            rows = read_csv(dest / "network_flows.csv")
            self.assertEqual(rows[0]["src"], "192.0.2.10"); self.assertEqual(rows[0]["dst"], "198.51.100.20")
            self.assertEqual(rows[0]["srcport"], "443"); self.assertEqual(rows[0]["dstport"], "80")
            self.assertEqual(rows[0]["protocol"], "tcp"); self.assertEqual(rows[0]["bytes"], "1000")
            self.assertEqual(rows[0]["packets"], "10"); self.assertEqual(rows[0]["ts"], "1700000000")
            self.assertEqual(rows[1]["action"], "REJECT")

    def test_flow_csv_quoted_crlf(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, dest = Path(tmp) / "in", Path(tmp) / "out"; root.mkdir(); dest.mkdir()
            (root / "flows.csv").write_bytes(
                b'srcaddr,dstaddr,srcport,dstport,protocol,packets,bytes,start,action\r\n'
                b'"192.0.2.10",198.51.100.20,443,80,17,3,42,1700000000,ACCEPT\r\n'
                b'bad,row\r\n')
            counts = mill.parse_network_logs(root, dest, "network_flow", "coll1")
            self.assertEqual(counts["flow_rows"], 1); self.assertEqual(counts["malformed"], 1)
            row = read_csv(dest / "network_flows.csv")[0]
            self.assertEqual((row["protocol"], row["bytes"], row["packets"]), ("udp", "42", "3"))

    def test_flow_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, dest = Path(tmp) / "in", Path(tmp) / "out"; root.mkdir(); dest.mkdir()
            (root / "flows.jsonl").write_text(
                '{"src_ip": "192.0.2.10", "dst_ip": "198.51.100.20", "src_port": 443, "dst_port": 80, "proto": "tcp", "bytes": 9, "packets": 1, "start": 1700000000, "action": "accept"}\nnot json\n', encoding="utf-8")
            counts = mill.parse_network_logs(root, dest, "network_flow", "coll1")
            self.assertEqual((counts["flow_rows"], counts["malformed"]), (1, 1))
            self.assertEqual(read_csv(dest / "network_flows.csv")[0]["action"], "ACCEPT")

    def test_zeek_tsv_unset_unknown_close(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, dest = Path(tmp) / "in", Path(tmp) / "out"; root.mkdir(); dest.mkdir()
            (root / "conn.log").write_text(ZEEK, encoding="utf-8")
            counts = mill.parse_network_logs(root, dest, "zeek", "coll1")
            self.assertEqual(counts, {"flow_rows": 0, "zeek_rows": 1, "malformed": 0})
            rows = read_csv(dest / "zeek_conn.csv")
            self.assertEqual(rows[0]["id.orig_h"], "192.0.2.10"); self.assertEqual(rows[0]["custom_field"], "")
            self.assertIn("custom_field", rows[0])  # unknown field preserved

    def test_zeek_missing_fields_and_crlf(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, dest = Path(tmp) / "in", Path(tmp) / "out"; root.mkdir(); dest.mkdir()
            (root / "conn.log").write_bytes(
                b"1700000000.0 C1\r\n#separator \\x09\r\n#path conn\r\n#fields ts uid\r\n1700000000.0 C2\r\n")
            counts = mill.parse_network_logs(root, dest, "zeek", "coll1")
            self.assertEqual((counts["zeek_rows"], counts["malformed"]), (1, 1))
            self.assertEqual(read_csv(dest / "zeek_conn.csv")[0]["uid"], "C2")

    def test_zeek_json_flattens_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, dest = Path(tmp) / "in", Path(tmp) / "out"; root.mkdir(); dest.mkdir()
            (root / "conn.json").write_text(
                '{"x-zeek": {"version": "8.1.0", "path": "conn"}, "ts": 1700000000.0, "uid": "C1", "id": {"orig_h": "192.0.2.10", "orig_p": 443}, "extra": "kept"}\n', encoding="utf-8")
            counts = mill.parse_network_logs(root, dest, "zeek", "coll1")
            self.assertEqual(counts["zeek_rows"], 1)
            row = read_csv(dest / "zeek_conn.csv")[0]
            self.assertEqual((row["id.orig_h"], row["id.orig_p"], row["extra"]), ("192.0.2.10", "443", "kept"))

    def test_process_one_zip_flow(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"; src.mkdir()
            zpath = src / "flows.zip"
            with zipfile.ZipFile(zpath, "w") as z:
                z.writestr("vpc-flow.log", VPC)
            report = mill.process_one(zpath, Path(tmp) / "unzip", Path(tmp) / "out")
            self.assertEqual(report["kind"], "network_flow"); self.assertEqual(report["flow_rows"], 1)
            self.assertEqual(report["plan"]["network_logs"], "run")
            self.assertTrue((Path(tmp) / "out" / "flows" / "network_flows.csv").is_file())

    def test_process_one_loose_zeek(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "src"; src.mkdir()
            loose = src / "conn.log"; loose.write_text(ZEEK, encoding="utf-8")
            report = mill.process_one(loose, Path(tmp) / "unzip", Path(tmp) / "out")
            self.assertEqual(report["kind"], "zeek"); self.assertEqual(report["zeek_rows"], 1)
            self.assertTrue((Path(report["results"]) / "zeek_conn.csv").is_file())


if __name__ == "__main__":
    unittest.main()
