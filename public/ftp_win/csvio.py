"""Shared CSV writing (BOM + CRLF, minimal quoting) for both mills.

Extracted verbatim from ftp_5_0.py:main() (plan 0.5) so the Windows and
Linux mills emit byte-identical CSVs. Do not duplicate the quoting logic.
"""
from pathlib import Path


def csv_cell(v) -> str:
    s = "" if v is None else str(v)
    if any(c in s for c in ',"\r\n'):
        return '"' + s.replace('"', '""') + '"'
    return s


def write_csv(path: Path, headers: list[str], rows: list[list]) -> None:
    lines = [",".join(csv_cell(h) for h in headers)]
    for row in rows:
        lines.append(",".join(csv_cell(c) for c in row))
    path.write_text("\ufeff" + "\r\n".join(lines) + "\r\n", encoding="utf-8")
