"""csv_cell / write_csv shared helper (plan 0.5): BOM + CRLF preserved."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ftp_win.csvio import csv_cell, write_csv


class CsvCell(unittest.TestCase):
    def test_plain_and_none(self):
        self.assertEqual(csv_cell("host1"), "host1")
        self.assertEqual(csv_cell(None), "")
        self.assertEqual(csv_cell(42), "42")

    def test_quoting(self):
        self.assertEqual(csv_cell("a,b"), '"a,b"')
        self.assertEqual(csv_cell('say "hi"'), '"say ""hi"""')
        self.assertEqual(csv_cell("a\nb"), '"a\nb"')
        self.assertEqual(csv_cell("a\rb"), '"a\rb"')


class WriteCsv(unittest.TestCase):
    def test_bom_crlf_and_trailing_newline(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "out.csv"
            write_csv(p, ["hostname", "note"], [["h1", "a,b"], ["h2", None]])
            self.assertEqual(
                p.read_bytes(),
                b"\xef\xbb\xbfhostname,note\r\nh1,\"a,b\"\r\nh2,\r\n",
            )

    def test_empty_rows_header_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "empty.csv"
            write_csv(p, ["a"], [])
            self.assertEqual(p.read_bytes(), b"\xef\xbb\xbfa\r\n")


if __name__ == "__main__":
    unittest.main()
