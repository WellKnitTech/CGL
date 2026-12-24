#!/usr/bin/env python3
"""Generate the deterministic ext4 smoke fixture for the CI disk-stage test.

Builds a small raw disk image with a single MBR (DOS) partition containing
an ext4 filesystem planted with fixed files, using only ``mkfs.ext4`` and
``dd`` — no loop mount, no debugfs, no root. The MBR is written by Python
so the only external dependency is e2fsprogs.

Layout (all contents fixed; see PLANTED):

    planted.txt                  (not icat-allowlisted)
    etc/passwd                   (icat allowlist)
    home/cbravo/.bash_history    (icat allowlist)
    var/log/messages             (icat allowlist)

Usage:
    python3 analysis/make_ext4_smoke_fixture.py --output ext4-smoke.raw

The image is never committed; CI regenerates it on every run.
"""

import argparse
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

PARTITION_START_SECTOR = 2048  # 1 MiB gap before the partition
SECTOR_SIZE = 512
DEFAULT_SIZE_MIB = 16

# path (relative to the filesystem root) -> exact file content.
PLANTED: dict[str, str] = {
    "planted.txt": "CGL ext4 smoke fixture\n",
    "etc/passwd": "cbravo:x:1000:1000:CGL Smoke:/home/cbravo:/bin/bash\n",
    "home/cbravo/.bash_history": "echo cgl-smoke\n",
    "var/log/messages": "cgl-smoke boot\n",
}


def _chs(lba: int) -> bytes:
    """Encode an LBA as a CHS triple (255 heads, 63 sectors/track)."""
    track = lba // (255 * 63)
    head = (lba // 63) % 255
    sector = (lba % 63) + 1
    cyl = min(track, 1023)
    return bytes([head, sector | ((cyl >> 2) & 0xC0), cyl & 0xFF])


def make_mbr(partition_start: int, partition_sectors: int) -> bytes:
    """One-partition DOS MBR: type 0x83 (Linux), rest zeroed."""
    mbr = bytearray(SECTOR_SIZE)
    entry = bytearray(16)
    entry[0] = 0x00  # not bootable
    entry[1:4] = _chs(partition_start)
    entry[4] = 0x83  # Linux native
    entry[5:8] = _chs(partition_start + partition_sectors - 1)
    struct.pack_into("<I", entry, 8, partition_start)
    struct.pack_into("<I", entry, 12, partition_sectors)
    mbr[446:462] = entry
    mbr[510:512] = b"\x55\xaa"
    return bytes(mbr)


def build_fixture(output: Path, size_mib: int = DEFAULT_SIZE_MIB) -> Path:
    if shutil.which("mkfs.ext4") is None:
        raise SystemExit("mkfs.ext4 not found: install e2fsprogs first")
    if shutil.which("dd") is None:
        raise SystemExit("dd not found")

    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="cgl-ext4-smoke-") as tmp:
        tmp = Path(tmp)
        staging = tmp / "rootfs"
        for rel, content in PLANTED.items():
            dest = staging / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(content, encoding="utf-8")

        # Filesystem occupies everything after the 1 MiB partition gap.
        fs_bytes = (size_mib - 1) * 1024 * 1024
        fs_image = tmp / "fs.img"
        with fs_image.open("wb") as fh:
            fh.truncate(fs_bytes)
        subprocess.run(
            ["mkfs.ext4", "-q", "-F", "-d", str(staging), "-L", "cgl-smoke",
             str(fs_image)],
            check=True,
        )

        partition_sectors = fs_bytes // SECTOR_SIZE
        total_sectors = PARTITION_START_SECTOR + partition_sectors
        with output.open("wb") as fh:
            fh.truncate(total_sectors * SECTOR_SIZE)
            fh.write(make_mbr(PARTITION_START_SECTOR, partition_sectors))
        subprocess.run(
            ["dd", f"if={fs_image}", f"of={output}", "bs=512",
             f"seek={PARTITION_START_SECTOR}", "conv=notrunc", "status=none"],
            check=True,
        )
    return output


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path,
                        help="raw disk image to write (not committed)")
    parser.add_argument("--size-mib", type=int, default=DEFAULT_SIZE_MIB,
                        help=f"total image size in MiB (default {DEFAULT_SIZE_MIB})")
    args = parser.parse_args(argv)
    if args.size_mib <= 1:
        parser.error("--size-mib must be greater than 1")
    build_fixture(args.output, args.size_mib)
    print(f"wrote {args.output} ({args.size_mib} MiB, ext4, 1 partition)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
