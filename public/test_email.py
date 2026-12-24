import base64, csv, hashlib, importlib.util, tempfile, unittest
from pathlib import Path

spec = importlib.util.spec_from_file_location("mill", Path(__file__).with_name("ftp_5_0.py"))
assert spec is not None and spec.loader is not None
mill = importlib.util.module_from_spec(spec); spec.loader.exec_module(mill)

ATT = b"hello-attachment"
EML_NESTED = (
    "From: cbravo@example.com\r\nTo: analyst@example.com\r\n"
    "Subject: Nested report\r\nMessage-ID: <m1@example.com>\r\n"
    "Date: Tue, 14 Nov 2023 22:13:20 +0000\r\n"
    "MIME-Version: 1.0\r\n"
    'Content-Type: multipart/mixed; boundary="outer"\r\n\r\n'
    "--outer\r\n"
    'Content-Type: multipart/alternative; boundary="inner"\r\n\r\n'
    "--inner\r\nContent-Type: text/plain\r\n\r\nbody-not-exported\r\n"
    "--inner--\r\n--outer\r\n"
    'Content-Type: application/octet-stream; name="note.txt"\r\n'
    'Content-Disposition: attachment; filename="note.txt"\r\n'
    "Content-Transfer-Encoding: base64\r\n\r\n"
    + base64.b64encode(ATT).decode() + "\r\n--outer--\r\n"
)
MBOX = (
    "From cbravo@example.com Tue Nov 14 22:13:20 2023\n"
    "From: cbravo@example.com\nTo: analyst@example.com\n"
    "Subject: First\nMessage-ID: <dup@example.com>\n"
    "Date: Tue, 14 Nov 2023 22:13:20 +0000\n\nfirst body\n"
    "From cbravo@example.com Tue Nov 14 22:14:20 2023\n"
    "From: cbravo@example.com\nTo: analyst@example.com\n"
    "Subject: Second no date\nMessage-ID: <dup@example.com>\n\nsecond body\n"
)


def read_csv(p):
    with open(p, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


class EmailMailbox(unittest.TestCase):
    def test_plan(self):
        plan = mill.plan_stages("email_mailbox")
        self.assertEqual(plan["email_parse"], "run")
        for s in ("json_csv", "recmd", "hayabusa", "ez_tools", "linux_common", "linux_logs", "linux"):
            self.assertEqual(plan[s], "skip", s)

    def test_eml_nested_mime_attachment_hashed_not_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, dest = Path(tmp) / "in", Path(tmp) / "out"; root.mkdir(); dest.mkdir()
            (root / "msg.eml").write_text(EML_NESTED, encoding="utf-8")
            counts = mill.parse_email_logs(root, dest, "coll1")
            self.assertEqual(counts, {"email_rows": 1, "email_attachments": 1,
                                      "email_queued": 0, "email_malformed": 0})
            rows = read_csv(dest / "email_messages.csv")
            self.assertEqual(rows[0]["ts"], "2023-11-14T22:13:20Z")
            self.assertEqual(rows[0]["subject"], "Nested report")
            self.assertEqual(rows[0]["attachment_count"], "1")
            self.assertIn(f"note.txt|{hashlib.sha256(ATT).hexdigest()}|{len(ATT)}", rows[0]["attachments"])
            self.assertNotIn("body-not-exported", (dest / "email_messages.csv").read_text())
            att = read_csv(dest / "email_attachments.csv")
            self.assertEqual(att[0]["filename"], "note.txt")
            self.assertEqual(att[0]["sha256"], hashlib.sha256(ATT).hexdigest())
            self.assertEqual(sorted(p.name for p in dest.iterdir()),
                             ["email_attachments.csv", "email_messages.csv"])

    def test_mbox_missing_date_and_duplicate_message_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, dest = Path(tmp) / "in", Path(tmp) / "out"; root.mkdir(); dest.mkdir()
            (root / "mail.mbox").write_text(MBOX, encoding="utf-8")
            counts = mill.parse_email_logs(root, dest, "coll1")
            self.assertEqual(counts["email_rows"], 2)
            rows = read_csv(dest / "email_messages.csv")
            self.assertEqual(rows[0]["flags"], "")
            self.assertEqual(rows[1]["ts"], "")
            self.assertEqual(rows[1]["flags"], "missing_date;duplicate_message_id")

    def test_pst_magic_queued_not_parsed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root, dest = Path(tmp) / "in", Path(tmp) / "out"; root.mkdir(); dest.mkdir()
            (root / "store.bin").write_bytes(b"\x21\x22SD\x42\x43\x00\x00" + b"\x00" * 32)
            counts = mill.parse_email_logs(root, dest, "coll1")
            self.assertEqual(counts, {"email_rows": 0, "email_attachments": 0,
                                      "email_queued": 1, "email_malformed": 0})
            queued = read_csv(dest / "email_queued.csv")
            self.assertEqual(queued[0]["format"], "pst")
            self.assertEqual(queued[0]["flags"], "queued_for_worker")
            self.assertFalse((dest / "email_messages.csv").exists())

    def test_loose_classify(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            eml = root / "msg.eml"; eml.write_text(EML_NESTED, encoding="utf-8")
            self.assertEqual(mill.classify_loose_file(eml), ("email_mailbox", []))
            pst = root / "store.pst"; pst.write_bytes(b"not-a-pst")
            self.assertEqual(mill.classify_loose_file(pst), ("email_mailbox", ["probe_required"]))
            edb = root / "store.edb"; edb.write_bytes(b"\xf3\x26\x89\x4e" + b"\x00" * 8)
            self.assertEqual(mill.classify_loose_file(edb), ("email_mailbox", []))
            self.assertEqual(mill.collection_stem(eml), "msg")

    def test_loose_eml_process_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            src, unzip, out = Path(tmp) / "src", Path(tmp) / "unzip", Path(tmp) / "out"
            src.mkdir(); unzip.mkdir(); out.mkdir()
            (src / "msg.eml").write_text(EML_NESTED, encoding="utf-8")
            report = mill.process_one(src / "msg.eml", unzip, out)
            self.assertEqual(report["kind"], "email_mailbox")
            self.assertEqual(report["email_rows"], 1)
            self.assertEqual(report["email_attachments"], 1)
            self.assertTrue((out / "msg" / "email_messages.csv").is_file())


if __name__ == "__main__":
    unittest.main()
