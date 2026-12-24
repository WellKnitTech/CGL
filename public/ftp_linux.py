#!/usr/bin/env python3
"""
CGL Linux worker — disk, memory, and Plaso stages (P2a/P2b/P2c).

Consumes collections queued by ftp_5_0.py: a queued marker is
``<out>/<collection>.COMPLETE`` (handoff copy) or ``<out>/<collection>/.COMPLETE``
with ``status == "queued"`` and ``plan.linux == "queued"`` (kind
``disk_image`` / ``memory_image``). Disk images run image_probe +
Sleuth Kit (mmls/fsstat/fls, icat allowlist only) and the Plaso
timeline stage (log2timeline → psort CSV); memory images run the
Volatility 3 stage (OS probe, then the pinned plugin set for that
OS). Both write ``<collection>.linux.COMPLETE``.

Stdlib only, Linux. Run inside the analysis container (see analysis/).

  python3 ftp_linux.py --source E:/data_ingest --out E:/Results/CSVOutput
  python3 ftp_linux.py --config ftp_linux.json
  python3 ftp_linux.py --doctor
  python3 ftp_linux.py --version
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import re
import shutil
import struct
import io
import sqlite3
import subprocess
import sys
import tarfile
import zipfile
import zlib
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ftp_win.csvio import write_csv  # noqa: E402

try:
    SCRIPT_VERSION = next(
        p.read_text().strip()
        for p in (Path(__file__).resolve().parent.parent / "VERSION",
                  Path(__file__).with_name("VERSION"))
        if p.is_file()
    )
except (OSError, StopIteration):
    SCRIPT_VERSION = "5.0.0-dev"

LOCK_NAME = ".ftp_linux.lock"

# Doctor contract: binary -> (apt/pip package it ships with, version probe).
# Later stage cards extend this table as they adopt a tool; the skeleton
# checks every tool the analysis container installs.
TOOLS: dict[str, dict[str, str]] = {
    "fls": {"package": "sleuthkit", "version_arg": "--version"},
    "mmls": {"package": "sleuthkit", "version_arg": "--version"},
    "fsstat": {"package": "sleuthkit", "version_arg": "--version"},
    "icat": {"package": "sleuthkit", "version_arg": "--version"},
    "img_stat": {"package": "sleuthkit", "version_arg": "--version"},
    "ewfinfo": {"package": "ewf-tools", "version_arg": "--version"},
    "affinfo": {"package": "afflib-tools", "version_arg": "--version"},
    "qemu-img": {"package": "qemu-utils", "version_arg": "--version"},
    "bulk_extractor": {"package": "bulk_extractor (source build)", "version_arg": "--version"},
    "vol": {"package": "volatility3 (pip)", "version_arg": "--version"},
    "psort": {"package": "plaso", "version_arg": "--version"},
    "log2timeline": {"package": "plaso", "version_arg": "--version"},
    # tcpdump is an opportunistic fallback only (checked with shutil.which
    # in pcap_summary); it is not a doctor requirement.
    "tshark": {"package": "tshark", "version_arg": "-v"},
}


def load_config(path: Path | None) -> dict:
    if not path or not path.is_file():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def resolve_roots(args) -> tuple[Path, Path]:
    cfg = load_config(Path(args.config) if args.config else None)
    source = args.source or cfg.get("source_root")
    out = args.out or cfg.get("output_root")
    if not source or not out:
        raise ValueError("--source and --out are required (or set source_root/output_root in --config)")
    return Path(source), Path(out)


def _pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


class PidLock:
    """PID lock on ``<out>/.ftp_linux.lock``.

    The lock file holds the owner's PID. A live owner blocks a second run;
    a dead owner's (stale) lock is taken over. Released on exit, and only
    removed if this process still owns it.
    """

    def __init__(self, out: Path):
        self.path = out / LOCK_NAME
        self.owned = False

    def acquire(self) -> bool:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        for _ in range(2):  # one retry after clearing a stale lock
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
            except FileExistsError:
                try:
                    owner = int(self.path.read_text(encoding="utf-8").strip())
                except (OSError, ValueError):
                    owner = -1
                if _pid_alive(owner):
                    return False
                try:
                    self.path.unlink()  # stale lock: owner is gone
                except FileNotFoundError:
                    pass
                continue
            except OSError:
                return False
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(str(os.getpid()))
            self.owned = True
            return True
        return False

    def release(self) -> None:
        if not self.owned:
            return
        self.owned = False
        try:
            if int(self.path.read_text(encoding="utf-8").strip()) == os.getpid():
                self.path.unlink()
        except (OSError, ValueError):
            pass

    def __enter__(self) -> "PidLock":
        if not self.acquire():
            raise RuntimeError("lock held")
        return self

    def __exit__(self, *exc) -> None:
        self.release()


def _read_marker(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _is_queued(report: dict) -> bool:
    plan = report.get("plan") or {}
    return report.get("status") == "queued" and (
        plan.get("linux") == "queued" or plan.get("container_inventory") == "queued"
        or plan.get("mobile_parse") == "queued"
        or plan.get("pcap_summary") == "queued")


def _linux_done(out: Path, name: str) -> bool:
    return (out / f"{name}.linux.COMPLETE").is_file() or \
        (out / name / f"{name}.linux.COMPLETE").is_file()


def find_queued(out: Path) -> list[dict]:
    """Queued markers under ``out``, deduplicated by collection.

    Scans both the handoff copy ``<out>/<name>.COMPLETE`` and the
    per-collection ``<out>/<name>/.COMPLETE``. Collections already finished
    by the Linux worker (``<name>.linux.COMPLETE`` present) are excluded.
    """
    found: dict[str, dict] = {}
    if not out.is_dir():
        return []
    candidates: list[Path] = []
    candidates.extend(sorted(out.glob("*.COMPLETE")))
    for sub in sorted(out.iterdir(), key=lambda p: p.name):
        if sub.is_dir() and not sub.is_symlink():
            candidates.append(sub / ".COMPLETE")
    for marker in candidates:
        if marker.name.endswith(".linux.COMPLETE"):
            continue
        report = _read_marker(marker)
        if not report or not _is_queued(report):
            continue
        name = report.get("collection") or marker.stem
        if not name or _linux_done(out, name) or name in found:
            continue
        entry = dict(report)
        entry["marker"] = str(marker)
        found[name] = entry
    return [found[name] for name in sorted(found)]


def tool_version(binary: str, arg: str) -> str | None:
    try:
        proc = subprocess.run([binary, arg], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    out = (proc.stdout or proc.stderr or "").strip().splitlines()
    return out[0].strip() if out else None


def doctor() -> dict:
    tools = {}
    for binary, spec in TOOLS.items():
        path = shutil.which(binary)
        tools[binary] = {
            "present": bool(path),
            "path": path,
            "package": spec["package"],
            "version": tool_version(binary, spec["version_arg"]) if path else None,
        }
    checks = {binary: info["present"] for binary, info in tools.items()}
    return {
        "version": SCRIPT_VERSION,
        "checks": checks,
        "tools": tools,
        "all_present": all(checks.values()),
    }


# --- Sleuth Kit disk stage (P2a) -------------------------------------------

# icat allowlist: exact paths (leading "/" optional) plus home/* patterns.
# Nothing outside this list is ever carved out of an image.
ICAT_ALLOWLIST_EXACT = {
    "etc/passwd", "etc/shadow", "etc/group",
    "var/log/auth.log", "var/log/secure", "var/log/messages", "var/log/syslog",
    "root/.bash_history", "root/.ash_history",
    "windows/system32/config/sam", "windows/system32/config/system",
    "windows/system32/config/software", "$mft",
}
ICAT_ALLOWLIST_PATTERNS = [
    re.compile(r"^home/[^/]+/\.bash_history$"),
    re.compile(r"^home/[^/]+/\.zsh_history$"),
]


def is_allowlisted(path: str) -> bool:
    norm = path.strip().lstrip("/").replace("\\", "/")
    if norm.lower() in ICAT_ALLOWLIST_EXACT:
        return True
    return any(p.match(norm) for p in ICAT_ALLOWLIST_PATTERNS)


def _icat_dest(unzip_dir: Path, path: str) -> Path | None:
    """Destination under ``unzip_dir`` for an ``fls`` path, or None.

    ``fls`` output is evidence-controlled: never let a ``..`` segment
    (or an absolute path) escape the collection's ``tsk/`` tree, even
    though the allowlist currently rejects such paths.
    """
    parts = [p for p in path.strip().lstrip("/").replace("\\", "/").split("/")
             if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        return None
    dest = (unzip_dir.joinpath(*parts)).resolve()
    if dest != unzip_dir.resolve() and unzip_dir.resolve() not in dest.parents:
        return None
    return dest


def run_tool(argv: list[str], timeout: int = 300) -> subprocess.CompletedProcess | None:
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        logging.warning("tool %s failed to run: %s", argv[0] if argv else "?", exc)
        return None


def _first_int(text: str, pattern: str) -> str:
    m = re.search(pattern, text, re.IGNORECASE | re.MULTILINE)
    if not m:
        return ""
    for group in m.groups():
        if group and group.strip():
            return group.strip()
    return ""


def detect_format(source: Path) -> tuple[str, str]:
    """Magic first, extension fallback. Returns (format, probe tool)."""
    try:
        head = source.read_bytes()[:32]
    except OSError:
        head = b""
    if head.startswith(b"EVF\x09"):
        return "E01", "ewfinfo"
    if head.startswith(b"AFF\x00"):
        return "AFF", "affinfo"
    if head.startswith(b"QFI\xfb"):
        return "qcow2", "qemu-img"
    if head.startswith(b"KDMV"):
        return "vmdk", "qemu-img"
    if head.startswith(b"<<< Oracle VM VirtualBox Disk Image >>>"):
        return "vdi", "qemu-img"
    ext = source.suffix.lower()
    if ext in (".e01", ".ex01", ".ewf"):
        return "E01", "ewfinfo"
    if ext in (".aff", ".aff4"):
        return "AFF", "affinfo"
    if ext in (".vhd", ".vhdx", ".vmdk", ".qcow2", ".qed", ".vdi"):
        return ext[1:], "qemu-img"
    return "raw", "img_stat"


def _parse_img_stat(text: str) -> dict[str, str]:
    def val(key: str) -> str:
        m = re.search(rf"^{re.escape(key)}:\s*(.+)$", text, re.IGNORECASE | re.MULTILINE)
        return m.group(1).strip() if m else ""
    return {
        "media_size": _first_int(val("MEDIA SIZE"), r"(\d+)") if val("MEDIA SIZE") else "",
        "sector_size": val("SECTOR SIZE"),
    }


def _parse_probe_generic(text: str) -> dict[str, str]:
    return {
        "media_size": _first_int(text, r"media\s*size[^0-9]*(\d+)") or _first_int(text, r"virtual\s*size[^()]*\((\d+)\s*bytes"),
        "sector_size": _first_int(text, r"sector\s*size[^0-9]*(\d+)"),
    }


def image_probe(source: Path, coll_dir: Path, tool_versions: dict) -> tuple[str, dict]:
    """Probe the image format. Writes image_probe.csv. Returns (status, info)."""
    fmt, tool = detect_format(source)
    version = tool_versions.setdefault(tool, tool_version(tool, TOOLS[tool]["version_arg"])) if shutil.which(tool) else None
    if not shutil.which(tool):
        info = {"source": str(source), "format": fmt, "media_size": "", "sector_size": "",
                "partitions": "", "tool": tool, "tool_version": ""}
        write_csv(coll_dir / "image_probe.csv",
                  ["source", "format", "media_size", "sector_size", "partitions", "tool", "tool_version"],
                  [[info[k] for k in ("source", "format", "media_size", "sector_size", "partitions", "tool", "tool_version")]])
        return "failed", info
    if tool == "ewfinfo":
        proc = run_tool([tool, str(source)])
    elif tool == "affinfo":
        proc = run_tool([tool, str(source)])
    elif tool == "qemu-img":
        proc = run_tool([tool, "info", str(source)])
    else:
        proc = run_tool([tool, str(source)])
    if proc is None or proc.returncode != 0:
        info = {"source": str(source), "format": fmt, "media_size": "", "sector_size": "",
                "partitions": "", "tool": tool, "tool_version": version or ""}
        write_csv(coll_dir / "image_probe.csv",
                  ["source", "format", "media_size", "sector_size", "partitions", "tool", "tool_version"],
                  [[info[k] for k in ("source", "format", "media_size", "sector_size", "partitions", "tool", "tool_version")]])
        return "failed", info
    parsed = _parse_img_stat(proc.stdout) if tool == "img_stat" else _parse_probe_generic(proc.stdout)
    if tool == "qemu-img" and not parsed["media_size"]:
        parsed["media_size"] = _first_int(proc.stdout, r"virtual\s*size:\s*[^\n]*\((\d+)\s*bytes")
    info = {"source": str(source), "format": fmt, "media_size": parsed.get("media_size", ""),
            "sector_size": parsed.get("sector_size", ""), "partitions": "", "tool": tool,
            "tool_version": version or ""}
    write_csv(coll_dir / "image_probe.csv",
              ["source", "format", "media_size", "sector_size", "partitions", "tool", "tool_version"],
              [[info[k] for k in ("source", "format", "media_size", "sector_size", "partitions", "tool", "tool_version")]])
    return "success", info


def parse_mmls(text: str) -> list[dict[str, str]]:
    rows = []
    for line in text.splitlines():
        parts = line.split()
        # Real mmls: "002:  000:000   0000002048   0000032767   0000030720   Linux (0x83)"
        # (slot, start:end CHS, start, end, length, desc). Older/fake output
        # omits the CHS column: "1 0000002048 0000004095 0000002048 Linux".
        # Header rows ("000: Meta ...", "001: ------- ...") are skipped by
        # the digit checks below.
        if len(parts) < 5 or not parts[0].rstrip(":").isdigit():
            continue
        if ":" in parts[1]:
            if len(parts) < 6 or not parts[2].isdigit() or not parts[4].isdigit():
                continue
            rows.append({"partition": parts[0].rstrip(":"), "offset": parts[2],
                         "length": parts[4], "desc": " ".join(parts[5:]), "flags": ""})
        else:
            if not parts[1].isdigit() or not parts[3].isdigit():
                continue
            rows.append({"partition": parts[0].rstrip(":"), "offset": parts[1],
                         "length": parts[3], "desc": " ".join(parts[4:]), "flags": ""})
    return rows


def parse_fsstat(text: str) -> dict[str, str]:
    def val(pattern: str) -> str:
        m = re.search(pattern, text, re.IGNORECASE | re.MULTILINE)
        return m.group(1).strip() if m else ""
    return {"filesystem_type": val(r"FILE SYSTEM TYPE:\s*(.+)"),
            "volume_name": val(r"Volume Name:\s*(.+)")}


_DATE_RE = re.compile(
    r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\d{4}"
    r"|\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\s*\(UTC\)")


def parse_fls(text: str) -> list[dict[str, str]]:
    rows = []
    for line in text.splitlines():
        deleted = line.startswith("*")
        body = line.lstrip("*")
        m = re.match(r"(\S+)\s+(\d+):[^\s]*\s+(.*)$", body)
        if not m:
            continue
        mode, inode, rest = m.groups()
        dates = _DATE_RE.findall(rest)
        first_date = _DATE_RE.search(rest)
        path, size = "", ""
        if first_date:
            head = rest[:first_date.start()].split()
            if len(head) == 1 and head[0].isdigit():
                # Legacy/fake layout: "<size> <one date> <path>".
                size = head[0]
                path = rest.split()[-1] if rest.split() else ""
            elif head:
                # Real fls -l layout: "<path> <4 dates> <size> <uid> <gid>".
                path = head[0]
                # Size is the first numeric token after the last date.
                last_date = list(_DATE_RE.finditer(rest))[-1]
                after = rest[last_date.end():].split()
                size = after[0] if after and after[0].isdigit() else ""
        else:
            # No parseable date (e.g. $OrphanFiles): path is the first token.
            tokens = rest.split()
            path = tokens[0] if tokens else ""
        rows.append({"path": path, "inode": inode, "size": size, "mode": mode,
                     "atime": dates[1] if len(dates) > 1 else "",
                     "mtime": dates[0] if dates else "",
                     "ctime": dates[2] if len(dates) > 2 else "",
                     "deleted": "true" if deleted else "false"})
    return rows


def _offset_args(offset: str | None) -> list[str]:
    return ["-o", offset] if offset else []


def sleuth_kit(source: Path, coll_dir: Path, unzip_dir: Path,
               tool_versions: dict) -> tuple[str, list[dict], list[dict], list[dict]]:
    """mmls -> partitions.csv, fsstat -> filesystems.csv, fls -> fls.csv,
    icat allowlist -> unzip/<collection>/tsk/ + tsk_extract_manifest.csv.
    Returns (status, partitions, filesystems, fls_rows)."""
    partitions: list[dict[str, str]] = []
    filesystems: list[dict[str, str]] = []
    fls_rows: list[dict[str, str]] = []
    if not shutil.which("mmls"):
        return "failed", partitions, filesystems, fls_rows
    proc = run_tool(["mmls", str(source)])
    if proc is None or proc.returncode != 0:
        return "failed", partitions, filesystems, fls_rows
    partitions = parse_mmls(proc.stdout)
    write_csv(coll_dir / "partitions.csv", ["partition", "offset", "length", "desc", "flags"],
              [[r[k] for k in ("partition", "offset", "length", "desc", "flags")] for r in partitions])
    # fsstat per partition; fall back to a single whole-image fsstat.
    targets: list[tuple[str, str]] = [(p["partition"], p["offset"]) for p in partitions] or [("", None)]  # type: ignore[list-item]
    fs_ok = False
    for part, offset in targets:
        if not shutil.which("fsstat"):
            break
        p2 = run_tool(["fsstat", *_offset_args(offset), str(source)])
        if p2 is None or p2.returncode != 0:
            filesystems.append({"partition": part, "offset": offset or "", "filesystem_type": "", "volume_name": ""})
            continue
        fs_ok = True
        parsed = parse_fsstat(p2.stdout)
        filesystems.append({"partition": part, "offset": offset or "",
                            "filesystem_type": parsed["filesystem_type"], "volume_name": parsed["volume_name"]})
    write_csv(coll_dir / "filesystems.csv", ["partition", "offset", "filesystem_type", "volume_name"],
              [[r[k] for k in ("partition", "offset", "filesystem_type", "volume_name")] for r in filesystems])
    if not fs_ok and not partitions:
        return "failed", partitions, filesystems, fls_rows
    # fls per filesystem partition (or once for a whole-image fs).
    fls_targets: list[str | None] = [p["offset"] for p in partitions] if partitions else [None]
    per_target: list[tuple[str | None, list[dict]]] = []
    for offset in fls_targets:
        if not shutil.which("fls"):
            break
        p3 = run_tool(["fls", "-r", "-p", "-l", *_offset_args(offset), str(source)])
        rows = parse_fls(p3.stdout) if p3 is not None and p3.returncode == 0 else []
        per_target.append((offset, rows))
        fls_rows.extend(rows)
    write_csv(coll_dir / "fls.csv",
              ["path", "inode", "size", "mode", "atime", "mtime", "ctime", "deleted"],
              [[r[k] for k in ("path", "inode", "size", "mode", "atime", "mtime", "ctime", "deleted")] for r in fls_rows])
    # icat allowlist only, keyed by the partition offset of the fls run.
    manifest: list[list] = []
    if shutil.which("icat"):
        seen: set[tuple[str, str]] = set()
        for offset, rows in per_target:
            for row in rows:
                if (row["inode"], row["path"]) in seen or not is_allowlisted(row["path"]):
                    continue
                seen.add((row["inode"], row["path"]))
                dest = _icat_dest(unzip_dir, row["path"])
                if dest is None:
                    logging.warning("icat %s rejected: destination escapes unzip dir", row["path"])
                    continue
                dest.parent.mkdir(parents=True, exist_ok=True)
                try:
                    with dest.open("wb") as fh:
                        proc = subprocess.run(["icat", *_offset_args(offset), str(source), row["inode"]],
                                              stdout=fh, stderr=subprocess.PIPE, text=True, timeout=300)
                except (OSError, subprocess.SubprocessError) as exc:
                    logging.warning("icat %s failed: %s", row["path"], exc)
                    continue
                if proc.returncode != 0:
                    logging.warning("icat %s exited %d", row["path"], proc.returncode)
                    continue
                data = dest.read_bytes()
                manifest.append([row["path"], row["inode"], hashlib.sha256(data).hexdigest(), len(data)])
    write_csv(coll_dir / "tsk_extract_manifest.csv", ["path", "inode", "sha256", "size"], manifest)
    return "success", partitions, filesystems, fls_rows


def run_bulk_extractor(source: Path, coll_dir: Path, bulk_dir: Path) -> str:
    """bulk_extractor, --bulk only. Writes bulk_extractor.csv summary counts."""
    if not shutil.which("bulk_extractor"):
        write_csv(coll_dir / "bulk_extractor.csv", ["source", "feature", "report_file", "count"],
                  [[str(source), "", "", ""]])
        return "failed"
    bulk_dir.mkdir(parents=True, exist_ok=True)
    proc = run_tool(["bulk_extractor", "-o", str(bulk_dir), str(source)])
    if proc is None or proc.returncode != 0:
        write_csv(coll_dir / "bulk_extractor.csv", ["source", "feature", "report_file", "count"],
                  [[str(source), "", "", ""]])
        return "failed"
    rows = []
    for report in sorted(bulk_dir.rglob("*.txt")):
        try:
            count = sum(1 for ln in report.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip())
        except OSError:
            count = 0
        rows.append([str(source), report.stem, str(report.relative_to(bulk_dir)), count])
    if not rows:
        rows.append([str(source), "", "", ""])
    write_csv(coll_dir / "bulk_extractor.csv", ["source", "feature", "report_file", "count"], rows)
    return "success"


# --- Volatility 3 memory stage (P2b) ---------------------------------------

# Probe order is pinned: first success wins. Plugin sets are pinned
# per OS (plan section 5, task 2b; verified against Volatility 3).
VOL_PROBES: list[tuple[str, str]] = [
    ("windows", "windows.info"),
    ("linux", "linux.info"),
    ("mac", "mac.info"),
]
VOL_PLUGINS: dict[str, list[str]] = {
    "windows": [
        "windows.pslist.PsList", "windows.netstat.Netstat",
        "windows.registry.HiveList", "windows.filescan.FileScan",
        "windows.malfind.Malfind", "windows.cmdline.CmdLine",
        "windows.handles.Handles", "windows.sockets.Sockets",
    ],
    "linux": [
        "linux.pslist.PsList", "linux.netstat.Netstat",
        "linux.filescan.FileScan", "linux.malfind.Malfind",
        "linux.lsof.Lsof", "linux.mountinfo.MountInfo",
    ],
    "mac": [
        "mac.pslist.PsList", "mac.netstat.Netstat",
        "mac.filescan.FileScan", "mac.lsof.Lsof",
    ],
}


def flatten_json(data, sep: str = "_") -> dict:
    """Flatten nested dicts/lists into ``a_b`` keys (ftp_windows pattern)."""
    out: dict = {}

    def walk(key, value):
        if isinstance(value, dict):
            for k, v in value.items():
                walk(f"{key}{sep}{k}" if key else str(k), v)
        elif isinstance(value, list):
            for i, v in enumerate(value):
                walk(f"{key}{sep}{i}" if key else str(i), v)
        else:
            out[key or "value"] = "" if value is None else value

    walk(None, data)
    return out


def _pick_probe_field(flat: dict, names: tuple[str, ...], substrings: tuple[str, ...] = ()) -> str:
    for name in names:
        for key, value in flat.items():
            if key.lower() == name and value != "":
                return str(value)
    for key, value in flat.items():
        low = key.lower()
        if value != "" and any(s in low for s in substrings):
            return str(value)
    return ""


def parse_info_probe(text: str) -> dict[str, str]:
    """Extract build/arch from a ``*.info`` probe's JSON (or text fallback)."""
    flat: dict = {}
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        data = None
    if isinstance(data, dict):
        flat = flatten_json(data)
    elif isinstance(data, list) and data and isinstance(data[0], dict):
        flat = flatten_json(data[0])
    if flat:
        return {
            "build": _pick_probe_field(
                flat, ("build", "ntbuildnumber", "kernel_version", "os_version",
                       "version", "os_build", "major/minor"), ("build", "kernel_version")),
            "arch": _pick_probe_field(
                flat, ("arch", "architecture", "machine_type", "machinetype",
                       "cpu_arch", "cpu"), ("arch", "machinetype")),
        }
    # Text fallback (non-JSON probe output).
    return {
        "build": _first_int(text, r"(?im)^\s*build[^0-9a-z]*([0-9a-z._-]+)"),
        "arch": _first_int(text, r"(?im)^\s*(?:arch|architecture|machine[ _-]?type)[^a-z0-9]*([a-z0-9._-]+)"),
    }


def _write_memory_probe(coll_dir: Path, source: Path, info: dict) -> None:
    headers = ["source", "os", "build", "arch", "probe_plugin", "tool_version"]
    row = [str(source), info.get("os", ""), info.get("build", ""), info.get("arch", ""),
           info.get("probe_plugin", ""), info.get("tool_version", "")]
    write_csv(coll_dir / "memory_probe.csv", headers, [row])


def _parse_vol_json(text: str) -> list[dict] | None:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        rows: list[dict] = []
        for line in text.splitlines():  # NDJSON fallback
            line = line.strip()
            if not line:
                continue
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                return None
            if isinstance(parsed, dict):
                rows.append(parsed)
            elif isinstance(parsed, list):
                rows.extend(item for item in parsed if isinstance(item, dict))
            else:
                return None
        return rows
    if isinstance(data, dict):
        return [data]
    if isinstance(data, list):
        return [item for item in data if isinstance(item, dict)]
    return None


def _plugin_to_csv(proc, dest: Path) -> bool:
    rows = _parse_vol_json(proc.stdout) if proc is not None and proc.returncode == 0 else None
    if rows is None:
        return False
    flat_rows = [flatten_json(r) for r in rows]
    headers: list[str] = []
    for flat in flat_rows:
        for key in flat:
            if key not in headers:
                headers.append(key)
    if not headers:
        headers = ["value"]
    write_csv(dest, headers, [[flat.get(h, "") for h in headers] for flat in flat_rows])
    return True


def volatility(source: Path, coll_dir: Path, tool_versions: dict) -> tuple[str, dict, list[str]]:
    """Probe OS, then run the pinned plugin set. Returns (status, info, flags).

    ``vol -f <img> --output=json <plugin>``; each plugin flattens to
    ``<plugin>.csv``. All probes failing -> ("failed", info, ["unknown_os"]).
    """
    version = tool_versions.setdefault(
        "vol", tool_version("vol", TOOLS["vol"]["version_arg"])) if shutil.which("vol") else None
    if not shutil.which("vol"):
        info = {"os": "", "build": "", "arch": "", "probe_plugin": "", "tool_version": ""}
        _write_memory_probe(coll_dir, source, info)
        return "skipped", info, ["vol_missing"]
    for os_name, probe_plugin in VOL_PROBES:
        proc = run_tool(["vol", "-f", str(source), "--output=json", probe_plugin], timeout=600)
        if proc is None or proc.returncode != 0:
            continue
        parsed = parse_info_probe(proc.stdout)
        info = {"os": os_name, "build": parsed["build"], "arch": parsed["arch"],
                "probe_plugin": probe_plugin, "tool_version": version or ""}
        _write_memory_probe(coll_dir, source, info)
        flags: list[str] = []
        succeeded = 0
        for plugin in VOL_PLUGINS[os_name]:
            p = run_tool(["vol", "-f", str(source), "--output=json", plugin], timeout=600)
            if _plugin_to_csv(p, coll_dir / f"{plugin}.csv"):
                succeeded += 1
            else:
                logging.warning("vol plugin %s failed", plugin)
                flags.append(f"volatility_plugin_failed:{plugin}")
        if succeeded == 0:
            flags.append("volatility_plugins_failed")
            return "failed", info, flags
        return "success", info, flags
    info = {"os": "unknown", "build": "", "arch": "", "probe_plugin": "",
            "tool_version": version or ""}
    _write_memory_probe(coll_dir, source, info)
    return "failed", info, ["unknown_os"]


# --- Plaso timeline stage (P2c) --------------------------------------------

def plaso(source: Path, coll_dir: Path, tool_versions: dict) -> tuple[str, list[str]]:
    """Plaso timeline: ``log2timeline --storage-file <tmp>.plaso <input>``
    then ``psort -o csv -w plaso.csv <tmp>.plaso``.

    ``source`` may be a disk image, a UAC extract dir, or a cloud
    export dir — passed through verbatim. ``plaso.csv`` is Plaso's own
    output, preserved byte-for-byte (never re-flattened). Either
    binary missing -> (\"skipped\", [\"plaso_missing\"]); any failure
    -> (\"failed\", [\"plaso_failed\"]). Never blocks the mill.
    """
    coll_dir.mkdir(parents=True, exist_ok=True)
    if not shutil.which("log2timeline") or not shutil.which("psort"):
        return "skipped", ["plaso_missing"]
    for tool in ("log2timeline", "psort"):
        if tool not in tool_versions:
            tool_versions[tool] = tool_version(tool, TOOLS[tool]["version_arg"])
    dest = coll_dir / "plaso.csv"
    fd, storage_name = tempfile.mkstemp(prefix="plaso-", suffix=".plaso")
    os.close(fd)
    storage = Path(storage_name)
    try:
        proc = run_tool(["log2timeline", "--storage-file", str(storage), str(source)],
                        timeout=3600)
        if proc is None or proc.returncode != 0:
            return "failed", ["plaso_failed"]
        proc = run_tool(["psort", "-o", "csv", "-w", str(dest), str(storage)],
                        timeout=3600)
        if proc is None or proc.returncode != 0 or not dest.is_file() or dest.stat().st_size == 0:
            try:
                dest.unlink()  # no partial timeline on failure
            except FileNotFoundError:
                pass
            return "failed", ["plaso_failed"]
        return "success", []
    finally:
        try:
            storage.unlink()
        except FileNotFoundError:
            pass

# --- mobile_parse stage (mobile_backup) -------------------------------------
# Stdlib only. iOS: read Manifest.db Files table (domain, relative_path,
# file_id, blob size) via a temp copy, read-only. Android .ab: parse the
# header lines, then list the zlib-compressed tar in memory only.
# Never decrypts (encrypted -> flag only), never extracts backup contents
# to disk, never runs ALEAPP/iLEAPP (not pinned in analysis/Dockerfile,
# so full parsing is flagged tool_missing).

MOBILE_INVENTORY_HEADERS = ["collection", "source_file", "sha256", "platform",
                            "domain", "relativePath", "fileID", "size", "flags"]


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _mobile_source(report: dict, source_root: Path):
    """Locate the backup artifact: extracted tree, loose file, or zip member.

    Returns ("ios", Path) / ("android", Path) / ("zip", Path) / None.
    Zip members are read in memory by the caller; nothing is extracted.
    """
    extract = report.get("extract")
    if extract and Path(extract).is_dir():
        for q in sorted(Path(extract).rglob("*"), key=lambda x: x.as_posix()):
            if q.is_file() and q.name.lower() == "manifest.db":
                return "ios", q
        for q in sorted(Path(extract).rglob("*.ab"), key=lambda x: x.as_posix()):
            if q.is_file():
                return "android", q
    src = resolve_image_source(report, source_root)
    if src is None:
        return None
    if src.suffix.lower() == ".ab":
        return "android", src
    if src.suffix.lower() == ".zip":
        try:
            with zipfile.ZipFile(src) as zf:
                names = zf.namelist()
        except (OSError, zipfile.BadZipFile):
            return None
        if any(n.rsplit("/", 1)[-1].lower() == "manifest.db" for n in names):
            return "zip", src
        if any(n.lower().endswith(".ab") for n in names):
            return "zip", src
    return None


def _manifest_rows(manifest_bytes: bytes, collection: str, source_file: str,
                   sha256: str, flags: list[str]) -> tuple[list[list], list[str]]:
    """Map Manifest.db Files rows. Encrypted/corrupt DBs flag, never crash."""
    if not manifest_bytes.startswith(b"SQLite format 3\x00"):
        return [], flags + ["encrypted_backup"]
    rows: list[list] = []
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td) / "Manifest.db"
        tmp.write_bytes(manifest_bytes)
        try:
            con = sqlite3.connect(f"file:{tmp}?mode=ro", uri=True)
            try:
                cur = con.execute(
                    "SELECT file_id, domain, relative_path, file FROM Files")
                for file_id, domain, rel, blob in cur:
                    rows.append([collection, source_file, sha256, "ios",
                                 domain or "", rel or "", file_id or "",
                                 len(blob) if isinstance(blob, (bytes, bytearray)) else 0,
                                 ";".join(flags)])
            finally:
                con.close()
        except sqlite3.Error:
            return [], flags + ["encrypted_backup"]
    return rows, flags


def _ab_rows(data: bytes, collection: str, source_file: str, sha256: str,
             flags: list[str]) -> tuple[list[list], list[str], bool]:
    """Parse an .ab header + zlib-tar listing. Returns (rows, flags, ok)."""
    lines = data.split(b"\n", 4)
    if len(lines) < 4 or lines[0] != b"ANDROID BACKUP":
        return [], flags + ["probe_required"], False
    version, compression, encryption = (l.decode("utf-8", errors="replace").strip()
                                        for l in lines[1:4])
    header_flags = flags + [f"version={version}", f"compression={compression}",
                            f"encryption={encryption}"]
    if encryption.lower() != "none":
        return [], header_flags + ["encrypted_backup"], True
    rows = [[collection, source_file, sha256, "android", "", "", "", 0,
             ";".join(header_flags)]]
    if compression != "1":
        return rows, header_flags + ["probe_required"], False
    try:
        raw = zlib.decompress(lines[4])
    except zlib.error:
        return rows, header_flags + ["truncated_backup"], False
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tf:
            for member in tf:
                rows.append([collection, source_file, sha256, "android", "",
                             member.name, "", member.size, ";".join(header_flags)])
    except (tarfile.TarError, EOFError, OSError):
        return rows, header_flags + ["truncated_backup"], False
    return rows, header_flags, True


def mobile_parse(report: dict, source_root: Path, out: Path) -> dict:
    name = report["collection"]
    coll_dir = out / name
    coll_dir.mkdir(parents=True, exist_ok=True)
    stages: dict[str, str] = {}
    flags: list[str] = ["tool_missing"]  # ALEAPP/iLEAPP not pinned; stdlib only
    located = _mobile_source(report, source_root)
    if located is None:
        stages["mobile_parse"] = "failed"
        flags.append("source_missing")
        status = "failed"
    else:
        kind, path = located
        try:
            sha = _sha256_file(path)
        except OSError:
            sha = ""
        rows: list[list] = []
        ok = True
        if kind == "ios":
            rows, flags = _manifest_rows(path.read_bytes(), name, path.name, sha, flags)
        elif kind == "android":
            rows, flags, ok = _ab_rows(path.read_bytes(), name, path.name, sha, flags)
        else:  # zip: read the member in memory, never extract it
            try:
                with zipfile.ZipFile(path) as zf:
                    member = next((n for n in zf.namelist()
                                   if n.rsplit("/", 1)[-1].lower() == "manifest.db"), None)
                    if member is None:
                        member = next(n for n in zf.namelist() if n.lower().endswith(".ab"))
                    data = zf.read(member)
            except (OSError, zipfile.BadZipFile, StopIteration):
                rows, flags, ok = [], flags + ["probe_required"], False
            else:
                if member.rsplit("/", 1)[-1].lower() == "manifest.db":
                    rows, flags = _manifest_rows(data, name, member, sha, flags)
                else:
                    rows, flags, ok = _ab_rows(data, name, member, sha, flags)
        write_csv(coll_dir / "mobile_inventory.csv", MOBILE_INVENTORY_HEADERS, rows)
        stages["mobile_parse"] = "success" if ok else "failed"
        status = "ok" if ok else "failed"
    marker = {"script_version": SCRIPT_VERSION, "collection": name,
              "kind": report.get("kind"), "status": status, "stages": stages,
              "tool_versions": {}, "flags": flags}
    (out / f"{name}.linux.COMPLETE").write_text(json.dumps(marker, indent=2), encoding="utf-8")
    return marker

def process_memory(report: dict, source_root: Path, out: Path) -> dict:
    name = report["collection"]
    coll_dir = out / name
    coll_dir.mkdir(parents=True, exist_ok=True)
    tool_versions: dict[str, str | None] = {}
    stages: dict[str, str] = {}
    flags: list[str] = []
    image = resolve_image_source(report, source_root)
    if image is None:
        stages["volatility"] = "failed"
        flags.append("source_missing")
        status = "failed"
    else:
        vol_status, _info, vol_flags = volatility(image, coll_dir, tool_versions)
        stages["volatility"] = vol_status
        flags.extend(vol_flags)
        status = "ok" if vol_status == "success" else "failed"
    marker = {"script_version": SCRIPT_VERSION, "collection": name, "kind": report.get("kind"),
              "status": status, "stages": stages, "tool_versions": tool_versions, "flags": flags}
    (out / f"{name}.linux.COMPLETE").write_text(json.dumps(marker, indent=2), encoding="utf-8")
    return marker


def resolve_image_source(report: dict, source_root: Path) -> Path | None:
    for key in ("source", "archive"):
        value = report.get(key)
        if value:
            p = Path(value)
            if p.is_file():
                return p
            candidate = source_root / p.name
            if candidate.is_file():
                return candidate
    return None


def process_disk(report: dict, source_root: Path, out: Path, unzip_root: Path,
                 bulk: bool = False, plaso_enabled: bool = True) -> dict:
    name = report["collection"]
    coll_dir = out / name
    coll_dir.mkdir(parents=True, exist_ok=True)
    tool_versions: dict[str, str | None] = {}
    stages: dict[str, str] = {}
    flags: list[str] = []
    image = resolve_image_source(report, source_root)
    if image is None:
        stages["image_probe"] = "failed"
        flags.append("source_missing")
        status = "failed"
    else:
        probe_status, _info = image_probe(image, coll_dir, tool_versions)
        stages["image_probe"] = probe_status
        if probe_status != "success":
            flags.append("image_probe_failed")
            status = "failed"
        else:
            tsk_status, _p, _f, _rows = sleuth_kit(image, coll_dir, unzip_root / name / "tsk", tool_versions)
            stages["sleuth_kit"] = tsk_status
            if tsk_status != "success":
                flags.append("sleuth_kit_failed")
                status = "failed"
            else:
                status = "ok"
                if bulk:
                    stages["bulk_extractor"] = run_bulk_extractor(image, coll_dir, coll_dir / "bulk")
                    if stages["bulk_extractor"] != "success":
                        flags.append("bulk_extractor_failed")
            # Plaso is independent of TSK: a probe success is enough to
            # try it, and its outcome never changes the disk status.
            if plaso_enabled:
                plaso_status, plaso_flags = plaso(image, coll_dir, tool_versions)
                stages["plaso_timeline"] = plaso_status
                flags.extend(plaso_flags)
    marker = {"script_version": SCRIPT_VERSION, "collection": name, "kind": report.get("kind"),
              "status": status, "stages": stages, "tool_versions": tool_versions, "flags": flags}
    (out / f"{name}.linux.COMPLETE").write_text(json.dumps(marker, indent=2), encoding="utf-8")
    return marker


# --- container_inventory stage (container_image) ----------------------------
# Inventory only: list tar members, parse small manifest/index/config JSON
# in memory. No image pull, no running containers, no layer extraction.
def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def process_container(report: dict, source_root: Path, out: Path) -> dict:
    name = report["collection"]
    coll_dir = out / name
    coll_dir.mkdir(parents=True, exist_ok=True)
    stages: dict[str, str] = {}
    flags: list[str] = []
    source = resolve_image_source(report, source_root)
    if source is None:
        stages["container_inventory"] = "failed"
        flags.append("source_missing")
        status = "failed"
    else:
        try:
            import ftp_5_0 as mill
            rows, inv_flags = mill.container_inventory(source, name, _sha256_file(source))
            write_csv(coll_dir / "container_inventory.csv",
                      mill.CONTAINER_INVENTORY_HEADERS,
                      [[r.get(h, "") for h in mill.CONTAINER_INVENTORY_HEADERS]
                       for r in rows])
            flags.extend(inv_flags)
            stages["container_inventory"] = "success" if rows else "failed"
            status = "ok" if rows else "failed"
            if not rows:
                flags.append("container_inventory_empty")
        except Exception as exc:  # never crash the worker on one collection
            stages["container_inventory"] = "failed"
            flags.append(f"container_inventory_error:{type(exc).__name__}")
            status = "failed"
    marker = {"script_version": SCRIPT_VERSION, "collection": name,
              "kind": report.get("kind"), "status": status,
              "stages": stages, "flags": flags}
    (out / f"{name}.linux.COMPLETE").write_text(json.dumps(marker, indent=2),
                                                encoding="utf-8")
    return marker


# --- pcap_summary stage (network_pcap) --------------------------------------
# Header walk only: packet/interface counts, never payload parsing. tshark
# (when present) supplies packet counts; otherwise the stdlib walk below
# does. Corrupt/truncated headers stop the walk and flag, keeping counts
# gathered so far. The source is hashed in place, never copied or replayed.

PCAP_SUMMARY_HEADERS = ["collection", "source_file", "sha256", "format",
                        "endianness", "timestamp_resolution", "linktype",
                        "snaplen", "section_count", "interface_count",
                        "packet_count", "total_bytes", "tool", "tool_version",
                        "flags"]

_PCAP_MAGICS = {  # magic bytes -> (endianness, timestamp_resolution)
    b"\xd4\xc3\xb2\xa1": ("little", "microsecond"),
    b"\xa1\xb2\xc3\xd4": ("big", "microsecond"),
    b"\x4d\x3c\xb2\xa1": ("little", "nanosecond"),
    b"\xa1\xb2\x3c\x4d": ("big", "nanosecond"),
}
_PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"
_PCAPNG_BOM = b"\x1a\x2b\x3c\x4d"
_MAX_PCAPNG_BLOCK = 64 * 1024 * 1024  # sanity bound; real blocks are far smaller


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _walk_pcap(data: bytes) -> dict:
    """Stdlib header walk of a classic pcap. Returns summary fields + flags."""
    info = {"format": "pcap", "endianness": "", "timestamp_resolution": "",
            "linktype": "", "snaplen": "", "section_count": "1",
            "interface_count": "1", "packet_count": 0, "total_bytes": 0,
            "flags": []}
    if len(data) < 24:
        info["flags"].append("truncated_header")
        return info
    magic = data[:4]
    if magic not in _PCAP_MAGICS:
        info["flags"].append("corrupt_header")
        return info
    endian, resolution = _PCAP_MAGICS[magic]
    fmt = "<" if endian == "little" else ">"
    info.update(endianness=endian, timestamp_resolution=resolution)
    try:
        _vmaj, _vmin, _tz, _sig, snaplen, linktype = struct.unpack_from(fmt + "HHIIII", data, 4)
    except struct.error:
        info["flags"].append("truncated_header")
        return info
    info["snaplen"], info["linktype"] = str(snaplen), str(linktype)
    off = 24
    while off < len(data):
        if len(data) - off < 16:
            info["flags"].append("truncated_packet_header")
            break
        try:
            _ts_sec, _ts_frac, incl_len, _orig_len = struct.unpack_from(fmt + "IIII", data, off)
        except struct.error:
            info["flags"].append("corrupt_packet_header")
            break
        off += 16
        if incl_len > len(data) - off:
            info["flags"].append("truncated_packet")
            break
        info["packet_count"] += 1
        info["total_bytes"] += incl_len
        off += incl_len
    return info


def _walk_pcapng(data: bytes) -> dict:
    """Stdlib block walk of pcapng. Counts sections/IDBs/packets only;
    packet payloads are skipped via block length, never parsed."""
    info = {"format": "pcapng", "endianness": "", "timestamp_resolution": "",
            "linktype": "", "snaplen": "", "section_count": "0",
            "interface_count": "0", "packet_count": 0, "total_bytes": 0,
            "flags": []}
    off = 0
    while off < len(data):
        if len(data) - off < 12:
            info["flags"].append("truncated_block")
            break
        if data[off:off + 4] == _PCAPNG_SHB:
            if len(data) - off < 12 or data[off + 8:off + 12] not in (_PCAPNG_BOM, _PCAPNG_BOM[::-1]):
                info["flags"].append("corrupt_section_header")
                break
            # BOM bytes are 1A 2B 3C 4D in file order for LE, reversed for BE.
            endian = "little" if data[off + 8:off + 12] == _PCAPNG_BOM else "big"
            fmt = "<" if endian == "little" else ">"
            try:
                block_len = struct.unpack_from(fmt + "I", data, off + 4)[0]
            except struct.error:
                info["flags"].append("corrupt_section_header")
                break
            if block_len < 12 or block_len > len(data) - off or block_len > _MAX_PCAPNG_BLOCK:
                info["flags"].append("corrupt_block_length")
                break
            info["section_count"] = str(int(info["section_count"]) + 1)
            info["endianness"] = endian
            info["timestamp_resolution"] = "microsecond"  # SHB default; IDB tsresol not decoded
            off += block_len
            continue
        # Non-SHB block: endianness comes from the current section.
        fmt = "<" if info["endianness"] == "little" else ">"
        try:
            block_type, block_len = struct.unpack_from(fmt + "II", data, off)
        except struct.error:
            info["flags"].append("corrupt_block")
            break
        if block_len < 12 or block_len > len(data) - off or block_len > _MAX_PCAPNG_BLOCK:
            info["flags"].append("corrupt_block_length")
            break
        if block_type == 0x00000001:  # Interface Description Block
            info["interface_count"] = str(int(info["interface_count"]) + 1)
            if len(data) - off >= 20:
                try:
                    info["linktype"] = str(struct.unpack_from(fmt + "H", data, off + 8)[0])
                except struct.error:
                    pass
        elif block_type in (0x00000006, 0x00000003):  # Enhanced / Simple Packet Block
            info["packet_count"] += 1
            if block_type == 0x00000006 and len(data) - off >= 28:
                try:
                    info["total_bytes"] += struct.unpack_from(fmt + "I", data, off + 20)[0]
                except struct.error:
                    pass
        off += block_len
    if info["section_count"] == "0" and not info["flags"]:
        info["flags"].append("corrupt_header")
    return info


def _tshark_packet_counts(source: Path) -> tuple[int, int] | None:
    """(packet_count, total_bytes) via tshark field output, or None."""
    proc = run_tool(["tshark", "-r", str(source), "-T", "fields",
                     "-e", "frame.number", "-e", "frame.len"], timeout=600)
    if proc is None or proc.returncode != 0:
        return None
    count, total = 0, 0
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if not parts or not parts[0].strip().isdigit():
            continue
        count += 1
        if len(parts) > 1 and parts[1].strip().isdigit():
            total += int(parts[1])
    return (count, total) if count else None


def pcap_summary(source: Path, coll_dir: Path, collection: str,
                 tool_versions: dict) -> tuple[str, dict, list[str]]:
    """Write pcap_summary.csv for one capture. Returns (status, info, flags)."""
    coll_dir.mkdir(parents=True, exist_ok=True)
    flags: list[str] = []
    if not source.is_file():
        info = {"format": "", "endianness": "", "timestamp_resolution": "",
                "linktype": "", "snaplen": "", "section_count": "",
                "interface_count": "", "packet_count": "", "total_bytes": "",
                "tool": "", "tool_version": ""}
        flags.append("source_missing")
        _write_pcap_summary(coll_dir, collection, source, "", info, flags)
        return "failed", info, flags
    try:
        head = source.read_bytes()[:12]
    except OSError:
        head = b""
    if head.startswith(_PCAPNG_SHB):
        with open(source, "rb") as fh:
            data = fh.read()
        info = _walk_pcapng(data)
    elif head[:4] in _PCAP_MAGICS:
        with open(source, "rb") as fh:
            data = fh.read()
        info = _walk_pcap(data)
    else:
        info = {"format": "", "endianness": "", "timestamp_resolution": "",
                "linktype": "", "snaplen": "", "section_count": "",
                "interface_count": "", "packet_count": "", "total_bytes": "",
                "flags": ["corrupt_header"]}
    flags.extend(info.pop("flags", []))
    tool, version = "", ""
    if shutil.which("tshark"):
        version = tool_versions.setdefault(
            "tshark", tool_version("tshark", TOOLS["tshark"]["version_arg"]))
        counts = _tshark_packet_counts(source)
        if counts is not None:
            info["packet_count"], info["total_bytes"] = counts
            tool = "tshark"
        else:
            flags.append("tshark_failed")
    elif shutil.which("tcpdump"):
        flags.append("tool_missing")  # tcpdump present but no tshark: walk only
    else:
        flags.append("tool_missing")
    info["tool"], info["tool_version"] = tool, version or ""
    _write_pcap_summary(coll_dir, collection, source, _sha256_file(source), info, flags)
    status = "failed" if any(f.startswith(("corrupt", "truncated", "source_missing")) for f in flags) else "success"
    return status, info, flags


def _write_pcap_summary(coll_dir: Path, collection: str, source: Path,
                        sha256: str, info: dict, flags: list[str]) -> None:
    row = [collection, str(source), sha256,
           info.get("format", ""), info.get("endianness", ""),
           info.get("timestamp_resolution", ""), info.get("linktype", ""),
           info.get("snaplen", ""), info.get("section_count", ""),
           info.get("interface_count", ""), str(info.get("packet_count", "")),
           str(info.get("total_bytes", "")), info.get("tool", ""),
           info.get("tool_version", ""), ";".join(flags)]
    write_csv(coll_dir / "pcap_summary.csv", PCAP_SUMMARY_HEADERS, [row])


def process_pcap(report: dict, source_root: Path, out: Path) -> dict:
    name = report["collection"]
    coll_dir = out / name
    coll_dir.mkdir(parents=True, exist_ok=True)
    tool_versions: dict[str, str | None] = {}
    stages: dict[str, str] = {}
    flags: list[str] = []
    source = resolve_image_source(report, source_root)
    if source is None:
        stages["pcap_summary"] = "failed"
        flags.append("source_missing")
        status = "failed"
    else:
        pcap_status, _info, pcap_flags = pcap_summary(source, coll_dir, name, tool_versions)
        stages["pcap_summary"] = pcap_status
        flags.extend(pcap_flags)
        status = "ok" if pcap_status == "success" else "failed"
    marker = {"script_version": SCRIPT_VERSION, "collection": name, "kind": report.get("kind"),
              "status": status, "stages": stages, "tool_versions": tool_versions, "flags": flags}
    (out / f"{name}.linux.COMPLETE").write_text(json.dumps(marker, indent=2), encoding="utf-8")
    return marker


def process_memory(report: dict, source_root: Path, out: Path) -> dict:
    name = report["collection"]
    coll_dir = out / name
    coll_dir.mkdir(parents=True, exist_ok=True)
    tool_versions: dict[str, str | None] = {}
    stages: dict[str, str] = {}
    flags: list[str] = []
    image = resolve_image_source(report, source_root)
    if image is None:
        stages["volatility"] = "failed"
        flags.append("source_missing")
        status = "failed"
    else:
        vol_status, _info, vol_flags = volatility(image, coll_dir, tool_versions)
        stages["volatility"] = vol_status
        flags.extend(vol_flags)
        status = "ok" if vol_status == "success" else "failed"
    marker = {"script_version": SCRIPT_VERSION, "collection": name, "kind": report.get("kind"),
              "status": status, "stages": stages, "tool_versions": tool_versions, "flags": flags}
    (out / f"{name}.linux.COMPLETE").write_text(json.dumps(marker, indent=2), encoding="utf-8")
    return marker


def resolve_image_source(report: dict, source_root: Path) -> Path | None:
    for key in ("source", "archive"):
        value = report.get(key)
        if value:
            p = Path(value)
            if p.is_file():
                return p
            candidate = source_root / p.name
            if candidate.is_file():
                return candidate
    return None


def process_disk(report: dict, source_root: Path, out: Path, unzip_root: Path,
                 bulk: bool = False, plaso_enabled: bool = True) -> dict:
    name = report["collection"]
    coll_dir = out / name
    coll_dir.mkdir(parents=True, exist_ok=True)
    tool_versions: dict[str, str | None] = {}
    stages: dict[str, str] = {}
    flags: list[str] = []
    image = resolve_image_source(report, source_root)
    if image is None:
        stages["image_probe"] = "failed"
        flags.append("source_missing")
        status = "failed"
    else:
        probe_status, _info = image_probe(image, coll_dir, tool_versions)
        stages["image_probe"] = probe_status
        if probe_status != "success":
            flags.append("image_probe_failed")
            status = "failed"
        else:
            tsk_status, _p, _f, _rows = sleuth_kit(image, coll_dir, unzip_root / name / "tsk", tool_versions)
            stages["sleuth_kit"] = tsk_status
            if tsk_status != "success":
                flags.append("sleuth_kit_failed")
                status = "failed"
            else:
                status = "ok"
                if bulk:
                    stages["bulk_extractor"] = run_bulk_extractor(image, coll_dir, coll_dir / "bulk")
                    if stages["bulk_extractor"] != "success":
                        flags.append("bulk_extractor_failed")
            # Plaso is independent of TSK: a probe success is enough to
            # try it, and its outcome never changes the disk status.
            if plaso_enabled:
                plaso_status, plaso_flags = plaso(image, coll_dir, tool_versions)
                stages["plaso_timeline"] = plaso_status
                flags.extend(plaso_flags)
    marker = {"script_version": SCRIPT_VERSION, "collection": name, "kind": report.get("kind"),
              "status": status, "stages": stages, "tool_versions": tool_versions, "flags": flags}
    (out / f"{name}.linux.COMPLETE").write_text(json.dumps(marker, indent=2), encoding="utf-8")
    return marker

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=f"CGL Linux worker {SCRIPT_VERSION} — disk/memory image stages")
    p.add_argument("--source", default=None, help="Collections source root")
    p.add_argument("--out", default=None, help="CSVOutput root (queued markers live here)")
    p.add_argument("--config", default=None, help="JSON config: source_root / output_root")
    p.add_argument("--unzip", default=None, help="Extracted root (default: <out>/unzip); icat output goes to <unzip>/<collection>/tsk/")
    p.add_argument("--bulk", action="store_true", help="run bulk_extractor (slow; off by default)")
    p.add_argument("--plaso", dest="plaso", action="store_true", default=None,
                   help="run Plaso timeline stage (default on)")
    p.add_argument("--no-plaso", dest="plaso", action="store_false",
                   help="skip Plaso timeline stage (overrides do_plaso config)")
    p.add_argument("--version", action="store_true", help="print version and exit")
    p.add_argument("--doctor", action="store_true", help="check analysis tools and exit (JSON)")
    p.add_argument("--verbose", "-v", action="store_true")
    args = p.parse_args(argv)

    if args.version:
        print(SCRIPT_VERSION)
        return 0
    if args.doctor:
        report = doctor()
        print(json.dumps(report, indent=2))
        return 0 if report["all_present"] else 1

    logging.basicConfig(level=logging.INFO if args.verbose else logging.WARNING,
                        format="%(asctime)s | %(levelname)s | %(message)s")
    try:
        source, out = resolve_roots(args)
    except ValueError as exc:
        print(json.dumps({"version": SCRIPT_VERSION, "status": "error", "error": str(exc)}))
        return 2
    lock = PidLock(out)
    if not lock.acquire():
        print(json.dumps({"version": SCRIPT_VERSION, "status": "ignored",
                          "reason": "lock held by another ftp_linux run"}))
        return 0
    try:
        queued = find_queued(out)
        cfg = load_config(Path(args.config) if args.config else None)
        unzip_root = Path(args.unzip) if args.unzip else Path(cfg.get("unzip_root") or (out / "unzip"))
        bulk = args.bulk or bool(cfg.get("bulk"))
        do_plaso = args.plaso if args.plaso is not None else bool(cfg.get("do_plaso", True))
        results = []
        for entry in queued:
            if entry.get("kind") == "disk_image":
                results.append(process_disk(entry, source, out, unzip_root, bulk=bulk,
                                            plaso_enabled=do_plaso))
            elif entry.get("kind") == "mobile_backup":
                results.append(mobile_parse(entry, source, out))
            elif entry.get("kind") == "network_pcap":
                results.append(process_pcap(entry, source, out))
            elif entry.get("kind") == "memory_image":
                results.append(process_memory(entry, source, out))
            elif entry.get("kind") == "container_image":
                results.append(process_container(entry, source, out))
        print(json.dumps({
            "version": SCRIPT_VERSION,
            "status": "ok",
            "source": str(source),
            "out": str(out),
            "queued": [q["collection"] for q in queued],
            "count": len(queued),
            "processed": [{"collection": r["collection"], "status": r["status"], "stages": r["stages"]}
                          for r in results],
        }, indent=2))
        return 0
    finally:
        lock.release()


if __name__ == "__main__":
    sys.exit(main())
