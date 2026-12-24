#!/usr/bin/env python3
"""Assert the observable contract of the real ext4 smoke run.

Runs on the CI host after ``docker run`` has executed the real
``ftp_linux.py`` entry point against the fixture image. Asserts only on
the Sleuth Kit stage and its marker — Plaso is independent of TSK status
in ``process_disk`` and its outcome is deliberately not asserted.

Checks:
  * <out>/<collection>.linux.COMPLETE: status == "ok" and
    stages.sleuth_kit == "success"
  * CSVOutput/<collection>/fls.csv contains a row for every planted file
  * CSVOutput/<collection>/filesystems.csv reports an ext filesystem
  * CSVOutput/<collection>/partitions.csv has at least one partition
  * CSVOutput/<collection>/tsk_extract_manifest.csv lists the
    icat-allowlisted planted files
  * the icat-carved copies under <unzip>/<collection>/tsk/ are
    byte-identical to the planted contents
"""

import argparse
import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from make_ext4_smoke_fixture import PLANTED  # noqa: E402

# Planted files that are on the icat allowlist and must be carved.
ICAT_EXPECTED = {"etc/passwd", "home/cbravo/.bash_history", "var/log/messages"}


def _fail(msg: str) -> None:
    raise AssertionError(msg)


def _read_csv(path: Path) -> list[dict[str, str]]:
    if not path.is_file():
        _fail(f"missing CSV: {path}")
    with path.open(newline="", encoding="utf-8-sig") as fh:
        return list(csv.DictReader(fh))


def check(out: Path, unzip: Path, collection: str) -> None:
    marker_path = out / f"{collection}.linux.COMPLETE"
    if not marker_path.is_file():
        _fail(f"missing marker: {marker_path}")
    marker = json.loads(marker_path.read_text(encoding="utf-8"))
    if marker.get("status") != "ok":
        _fail(f"marker status {marker.get('status')!r} != 'ok': {marker}")
    stages = marker.get("stages") or {}
    if stages.get("sleuth_kit") != "success":
        _fail(f"stages.sleuth_kit {stages.get('sleuth_kit')!r} != 'success': {marker}")
    print(f"marker OK: status=ok sleuth_kit=success (other stages: "
          f"{ {k: v for k, v in stages.items() if k != 'sleuth_kit'} })")

    coll_dir = out / collection
    fls_rows = _read_csv(coll_dir / "fls.csv")
    fls_paths = {row["path"].strip("/").lstrip("/") for row in fls_rows}
    missing = [p for p in PLANTED if p not in fls_paths]
    if missing:
        _fail(f"fls.csv missing planted paths {missing}; saw {sorted(fls_paths)}")
    print(f"fls.csv OK: {len(fls_rows)} rows, all {len(PLANTED)} planted paths present")

    fs_rows = _read_csv(coll_dir / "filesystems.csv")
    if not any("ext" in (row.get("filesystem_type") or "").lower() for row in fs_rows):
        _fail(f"filesystems.csv reports no ext filesystem: {fs_rows}")
    print(f"filesystems.csv OK: {fs_rows}")

    part_rows = _read_csv(coll_dir / "partitions.csv")
    if not part_rows:
        _fail("partitions.csv has no partition rows")
    print(f"partitions.csv OK: {len(part_rows)} partition(s)")

    manifest = _read_csv(coll_dir / "tsk_extract_manifest.csv")
    carved = {row["path"].strip("/").lstrip("/") for row in manifest}
    missing_carved = sorted(ICAT_EXPECTED - carved)
    if missing_carved:
        _fail(f"tsk_extract_manifest.csv missing allowlisted files {missing_carved}; saw {sorted(carved)}")
    for rel in sorted(ICAT_EXPECTED):
        extracted = unzip / collection / "tsk" / rel
        if not extracted.is_file():
            _fail(f"icat output missing: {extracted}")
        actual = extracted.read_bytes()
        if actual != PLANTED[rel].encode("utf-8"):
            _fail(f"icat output {extracted} content mismatch: {actual!r} != {PLANTED[rel]!r}")
    print(f"icat OK: {len(ICAT_EXPECTED)} allowlisted files carved byte-identical")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path, help="CSVOutput root")
    parser.add_argument("--unzip", required=True, type=Path, help="Extracted root")
    parser.add_argument("--collection", default="ext4-smoke")
    args = parser.parse_args(argv)
    try:
        check(args.out, args.unzip, args.collection)
    except AssertionError as exc:
        print(f"ext4 smoke assertion FAILED: {exc}", file=sys.stderr)
        return 1
    print("ext4 smoke: all assertions passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
