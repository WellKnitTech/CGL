"""Unit tests for the ext4 smoke fixture generator (no mkfs.ext4 needed)."""

import struct
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import make_ext4_smoke_fixture as fixture  # noqa: E402


class MbrTest(unittest.TestCase):
    def test_single_linux_partition_entry(self):
        mbr = fixture.make_mbr(2048, 30000)
        self.assertEqual(len(mbr), 512)
        self.assertEqual(mbr[510:512], b"\x55\xaa")
        entry = mbr[446:462]
        self.assertEqual(entry[0], 0x00)  # not bootable
        self.assertEqual(entry[4], 0x83)  # Linux native
        self.assertEqual(struct.unpack_from("<I", entry, 8)[0], 2048)
        self.assertEqual(struct.unpack_from("<I", entry, 12)[0], 30000)
        # Only one partition: the other three slots are zeroed.
        self.assertEqual(mbr[462:510], bytes(48))

    def test_chs_encoding(self):
        # LBA 0 -> head 0, sector 1, cyl 0.
        self.assertEqual(fixture._chs(0), bytes([0, 1, 0]))
        # LBA 2048 -> head 32, sector 33, cyl 0 (255 heads, 63 sec/track).
        self.assertEqual(fixture._chs(2048), bytes([32, 33, 0]))


class PlantedTest(unittest.TestCase):
    def test_planted_paths_are_unique_and_nonempty(self):
        self.assertEqual(len(fixture.PLANTED), 4)
        for rel, content in fixture.PLANTED.items():
            self.assertFalse(rel.startswith("/"), rel)
            self.assertTrue(content, rel)


if __name__ == "__main__":
    unittest.main()
