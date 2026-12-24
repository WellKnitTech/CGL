"""Registry completeness + find_ez_tool precedence for public/ftp_win/ez.py."""
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    "ez", Path(__file__).parent / "ftp_win" / "ez.py")
assert spec is not None and spec.loader is not None
ez = importlib.util.module_from_spec(spec)
sys.modules["ez"] = ez  # dataclasses need the module registered
spec.loader.exec_module(ez)

EXPECTED = {"MFTECmd", "PECmd", "LECmd", "RBCmd", "JLECmd",
            "AmcacheParser", "ShellBagsExplorer", "SrumECmd", "DB Browser"}


class RegistryCompleteness(unittest.TestCase):
    def test_exact_expected_set(self):
        self.assertEqual({t.name for t in ez.EZ_TOOLS}, EXPECTED)

    def test_every_entry_complete(self):
        for t in ez.EZ_TOOLS:
            with self.subTest(tool=t.name):
                self.assertTrue(t.exe_names, "exe_names empty")
                self.assertTrue(all(n.endswith(".exe") for n in t.exe_names))
                self.assertTrue(t.artifact_globs, "artifact_globs empty")
                self.assertTrue(t.output_name.endswith(".csv"))
                self.assertTrue(t.argv, "argv empty")
                self.assertTrue(t.requires_net)

    def test_frozen(self):
        with self.assertRaises(Exception):
            ez.EZ_TOOLS[0].name = "mutated"  # type: ignore[misc]

    def test_get_by_name_case_insensitive(self):
        self.assertEqual(ez.get_ez_tool("mftecmd").name, "MFTECmd")
        self.assertEqual(ez.get_ez_tool(" DB Browser ").name, "DB Browser")
        self.assertIsNone(ez.get_ez_tool("RECmd"))  # already wired elsewhere
        self.assertIsNone(ez.get_ez_tool("nope"))

    def test_artifact_globs(self):
        cases = [("MFTECmd", "$MFT", True), ("MFTECmd", "$J", True),
                 ("MFTECmd", "ntfs.txt", False),
                 ("PECmd", "CMD.EXE-123.pf", True),
                 ("LECmd", "notepad.lnk", True),
                 ("RBCmd", "$I01AB.txt", True),
                 ("JLECmd", "chrome.automaticDestinations-ms", True),
                 ("JLECmd", "chrome.customDestinations-ms", True),
                 ("AmcacheParser", "Amcache.hve", True),
                 ("ShellBagsExplorer", "NTUSER.DAT", True),
                 ("ShellBagsExplorer", "UsrClass.dat", True),
                 ("SrumECmd", "SRUDB.dat", True),
                 ("DB Browser", "foo.sqlite3", True),
                 ("DB Browser", "foo.db", True)]
        for name, fname, want in cases:
            with self.subTest(tool=name, file=fname):
                self.assertIs(ez.artifact_matches(ez.get_ez_tool(name), fname), want)

    def test_csvf_only_where_verified(self):
        # SrumECmd and SBECmd have no --csvf upstream; DB Browser has no CSV flag.
        for name in ("MFTECmd", "PECmd", "LECmd", "RBCmd", "JLECmd", "AmcacheParser"):
            self.assertIn("--csvf", ez.get_ez_tool(name).argv, name)
        for name in ("ShellBagsExplorer", "SrumECmd", "DB Browser"):
            self.assertNotIn("--csvf", ez.get_ez_tool(name).argv, name)
        self.assertIn("--dedupe", ez.get_ez_tool("ShellBagsExplorer").argv)
        self.assertIn("-d", ez.get_ez_tool("ShellBagsExplorer").argv)
        self.assertEqual(ez.get_ez_tool("AmcacheParser").requires_net, "net10")
        self.assertEqual(ez.get_ez_tool("DB Browser").requires_net, "none")

    def test_build_argv_expands_placeholders(self):
        mft = ez.get_ez_tool("MFTECmd")
        self.assertEqual(
            ez.build_argv(mft, Path("C:/ev/$MFT"), "C:/out"),
            ["-f", "C:/ev/$MFT", "--csv", "C:/out", "--csvf", "MFTECmd.csv"])
        db = ez.get_ez_tool("DB Browser")
        self.assertEqual(
            ez.build_argv(db, "x.db", "ignored", sql="q.sql"),
            ["-R", "-q", "-s", "q.sql", "x.db"])


class FindEzTool(unittest.TestCase):
    def _touch(self, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"fake")
        return path

    def test_override_file_wins(self):
        with tempfile.TemporaryDirectory() as tmp:
            want = self._touch(Path(tmp) / "MFTECmd.exe")
            self.assertEqual(ez.find_ez_tool("MFTECmd", override=want), want)

    def test_override_dir_and_ez_dir_precedence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            in_override = self._touch(root / "ovr" / "MFTECmd.exe")
            in_ez = self._touch(root / "ez" / "MFTECmd.exe")
            self.assertEqual(
                ez.find_ez_tool("MFTECmd", ez_dir=root / "ez", override=root / "ovr"),
                in_override)
            self.assertEqual(
                ez.find_ez_tool("MFTECmd", ez_dir=root / "ez"), in_ez)

    def test_nested_tool_subdir_and_recursive(self):
        with tempfile.TemporaryDirectory() as tmp:
            nested = self._touch(Path(tmp) / "net10" / "MFTECmd" / "MFTECmd.exe")
            self.assertEqual(ez.find_ez_tool("MFTECmd", ez_dir=tmp), nested)

    def test_not_found_returns_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(ez.Path, "home", return_value=Path(tmp)), \
                 patch.object(ez.shutil, "which", return_value=None):
                self.assertIsNone(
                    ez.find_ez_tool("MFTECmd", ez_dir=Path(tmp) / "empty"))
                self.assertIsNone(ez.find_ez_tool("unknown-tool"))

    def test_which_fallback(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(ez.Path, "home", return_value=Path(tmp)), \
                 patch.object(ez.shutil, "which", return_value="C:/bin/PECmd.exe"):
                self.assertEqual(
                    ez.find_ez_tool("PECmd", ez_dir=Path(tmp) / "empty"),
                    Path("C:/bin/PECmd.exe"))


class Sha256Allowlist(unittest.TestCase):
    def _write(self, tmp, name, data: bytes, allowlist) -> Path:
        exe = Path(tmp) / name
        exe.write_bytes(data)
        (Path(tmp) / ez.EZ_ALLOWLIST_FILENAME).write_text(
            json.dumps(allowlist), encoding="utf-8")
        return exe

    def test_listed_digest_verifies(self):
        import hashlib, json  # noqa: F401  (json used in _write)
        with tempfile.TemporaryDirectory() as tmp:
            digest = hashlib.sha256(b"fake").hexdigest()
            exe = self._write(tmp, "MFTECmd.exe", b"fake",
                              {"MFTECmd.exe": [digest]})
            allowlist = ez.load_ez_allowlist(Path(tmp) / ez.EZ_ALLOWLIST_FILENAME)
            self.assertEqual(ez.verify_ez_exe(exe, allowlist), (True, digest, "ok"))

    def test_missing_and_malformed_fail_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(ez.load_ez_allowlist(Path(tmp) / "absent.json"))
            bad = Path(tmp) / "bad.json"; bad.write_text("[1]", encoding="utf-8")
            self.assertIsNone(ez.load_ez_allowlist(bad))
            bad.write_text('{"MFTECmd.exe": ["not-hex"]}', encoding="utf-8")
            self.assertIsNone(ez.load_ez_allowlist(bad))

    def test_unlisted_and_mismatch(self):
        import hashlib, json  # noqa: F401
        with tempfile.TemporaryDirectory() as tmp:
            other = hashlib.sha256(b"other").hexdigest()
            exe = self._write(tmp, "MFTECmd.exe", b"fake", {"PECmd.exe": [other]})
            allowlist = ez.load_ez_allowlist(Path(tmp) / ez.EZ_ALLOWLIST_FILENAME)
            self.assertEqual(ez.verify_ez_exe(exe, allowlist)[2], "unlisted")
            exe.write_bytes(b"tampered")
            self.assertEqual(ez.verify_ez_exe(exe, None), (False, None, "missing_allowlist"))


if __name__ == "__main__":
    unittest.main()
