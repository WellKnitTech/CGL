#!/usr/bin/env python3
"""
CGL 5.0 — Collection Grind Ledger. Unattended auto mill.

Runs on Windows lab VMs (py -3 / python.exe / cgl.cmd). Stdlib only.
Collections may be Linux, macOS, ESXi, Synology, or Velociraptor Windows —
the mill host is Windows.

  py -3 ftp_5_0.py --source E:\\data_ingest --unzip E:\\Results\\Extracted --out E:\\Results\\CSVOutput --non-interactive
  py -3 ftp_5_0.py --config ftp50.json --non-interactive
  cgl.cmd
  powershell -File cgl.ps1 -RegisterTask
"""
from __future__ import annotations

import argparse
import hashlib
import csv
import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import zipfile
import zlib
from datetime import datetime, timezone
from pathlib import Path

try:
    SCRIPT_VERSION = next(p.read_text().strip() for p in (Path(__file__).resolve().parent.parent / "VERSION", Path(__file__).with_name("VERSION")) if p.is_file())
except (OSError, StopIteration):
    SCRIPT_VERSION = "5.0.0-dev"
STAGE_MARKER = ".COMPLETE"
LOCK_NAME = ".ftp.lock"

try:
    from ftp_win.csvio import csv_cell, write_csv
except ImportError:  # loaded via importlib spec (tests) — script dir not on sys.path
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from ftp_win.csvio import csv_cell, write_csv  # noqa: E402

WINDOWS_STAGES = ("json_csv", "recmd", "hayabusa")
NEW_STAGES = ("ez_tools", "velo_unzip")
WINDOWS_KINDS = ("velo_windows", "velo_files", "velo_offline")
RAW_WIN_SUFFIXES = (".evtx", ".reg", ".lnk", ".prefetch")
RAW_WIN_BASENAMES = {"$mft", "ntuser.dat", "sam", "security", "software", "system", "default", "user.dat"}
UAC_STAGES = ("synology_sqlite", "esxi_logs", "linux_common", "linux_logs")
CORE = ("extract", "classify", "digest")

SYN_DB_BASENAMES = {
    ".synoconndb": "SYNOCONNDB",
    "synoconndb": "SYNOCONNDB",
    ".synosysdb": "SYNOSYSDB",
    "synosysdb": "SYNOSYSDB",
    ".synosyslogdb": "SYNOSYSLOGDB",
    "synosyslogdb": "SYNOSYSLOGDB",
    ".synoaccountdb": "SYNOACCOUNTDB",
    "synoaccountdb": "SYNOACCOUNTDB",
}


def synology_label(name: str) -> str | None:
    """CSV label for a Synology SQLite basename, or None if not a Synology DB.

    Known DBs map to a fixed label; .SYNODRIVE* / .SYNOPOSTGRES* families
    keep their full basename as the label; any other .SYN*DB is dumped
    generically under its own basename. -wal/-shm sidecars are not DBs.
    """
    key = name.lower()
    if key.endswith(("-wal", "-shm", "-journal")):
        return None
    if key in SYN_DB_BASENAMES:
        return SYN_DB_BASENAMES[key]
    stem = key[1:] if key.startswith(".") else key
    if stem.startswith(("synodrive", "synopostgres")):
        return _syn_label(stem)
    if stem.startswith("syn") and stem.endswith("db") and len(stem) > 3:
        return _syn_label(stem)
    return None


def _syn_label(stem: str) -> str:
    return re.sub(r"[^A-Z0-9]+", "_", stem.upper()).strip("_") or "SYNO"
HISTORY_NAMES = {
    ".ash_history": "ash",
    ".bash_history": "bash",
    ".sh_history": "sh",
    ".zsh_history": "zsh",
    ".zhistory": "zsh",
    ".csh_history": "csh",
    ".tcsh_history": "tcsh",
    ".ksh_history": "ksh",
    ".history": "sh",
}
ESXI_LOGS = ("shell.log", "hostd.log", "vobd.log", "vmkernel.log", "rhttpproxy.log", "syslog.log", "vpxa.log", "auth.log")
PRIV = {"root", "admin", "administrator", "dcui"}
SKIP_USERS = {
    "bin", "daemon", "sys", "sync", "games", "man", "lp", "mail", "news", "uucp",
    "proxy", "list", "irc", "gnats", "nobody", "messagebus", "syslog", "sshd",
    "uuidd", "tcpdump", "polkitd", "dbus", "unknown", "-",
}
WIN_BAD = re.compile(r'[<>:"|?*]')


def plan_stages(kind: str) -> dict[str, str]:
    plan = {s: "skip" for s in CORE + WINDOWS_STAGES + UAC_STAGES + NEW_STAGES
            + ("image_probe", "sleuth_kit", "volatility", "plaso_timeline", "cloud_jsonl", "linux")}
    for s in CORE:
        plan[s] = "run"
    if kind == "disk_image":
        for s in ("image_probe", "sleuth_kit", "plaso_timeline", "linux"):
            plan[s] = "queued"
    elif kind == "memory_image":
        for s in ("image_probe", "volatility", "plaso_timeline", "linux"):
            plan[s] = "queued"
    elif kind.startswith("cloud_"):
        plan["cloud_jsonl"] = "run"
        plan["plaso_timeline"] = "queued"
    elif kind == "velo_windows":
        for s in WINDOWS_STAGES:
            plan[s] = "run"
        plan["ez_tools"] = "run"
    elif kind in ("velo_files", "velo_offline"):
        # Files-only / offline drops: raw Windows artifacts, no server JSON.
        # EZ + RECmd + Hayabusa run; JSON->CSV is skipped. Offline (.vrz)
        # additionally needs velo_unzip (velociraptor remap).
        plan["recmd"] = "run"
        plan["hayabusa"] = "run"
        plan["ez_tools"] = "run"
        plan["velo_unzip"] = "run" if kind == "velo_offline" else "skip"
    elif kind == "uac_synology":
        plan["synology_sqlite"] = "run"
        plan["linux_common"] = "run"
        plan["linux_logs"] = "run"
    elif kind == "uac_esxi":
        plan["esxi_logs"] = "run"
        plan["linux_common"] = "run"
    else:
        plan["linux_common"] = "run"
        plan["linux_logs"] = "run"
    return plan


# Magic-byte probe (plan 0.3). Signatures verified against upstream sources:
# E01 PRONOM fmt/803 (455646090D0AFF00); AFF 1.0 header "AFF\0" (AFFLIB);
# AFF4 is a ZIP container (information.turtle inside) — no byte magic, so
# .aff4 requires the ZIP signature; VHDX/QCOW2/VDI/VMDK per libmagic/file
# Magdir/virtual; VHD footer + DMG trailer are 512-byte end-of-file blocks
# (MS-VHD / UDIF); LiME header magic 0x4C694D45 little-endian = "EMiL"
# (Volatility LimeAddressSpace); Windows crash dumps start with "PAGE".
# Raw .raw/.dd/.img and plain .mem/.vmem/.dmp have no magic: extension only,
# flagged image_probe_required — the worker probes (img_stat/vol), never guess.
MAGIC = {
    ".e01": (b"EVF\x09\x0d\x0a\xff\x00", "disk_image"),
    ".ex01": (b"EVF\x09\x0d\x0a\xff\x00", "disk_image"),
    ".aff": (b"AFF\x00", "disk_image"),
    ".aff4": (b"PK\x03\x04", "disk_image"),
    ".vhdx": (b"vhdxfile", "disk_image"),
    ".qcow2": (b"QFI\xfb", "disk_image"),
    ".vdi": (b"<<< Oracle VM VirtualBox Disk Image >>>", "disk_image"),
    ".vmdk": (b"KDMV", "disk_image"),
    ".lime": (b"EMiL", "memory_image"),
    ".dmp": (b"PAGE", "memory_image"),
    ".vrz": (b"PK\x03\x04", "velo_offline"),
}
FOOTER_MAGIC = {
    ".vhd": (b"conectix", "disk_image"),
    ".dmg": (b"koly", "disk_image"),
}
RAW_DISK_SUFFIXES = (".raw", ".dd", ".img")
MEMORY_SUFFIXES = (".mem", ".vmem")
# Cloud-log shape markers (first bytes / tree content, not magic bytes).
CLOUD_SHAPES = (
    ("cloud_aws", ('"Records"',)),
    ("cloud_gcp", ('"protoPayload"',)),
    ("cloud_azure", ('"operationName"',)),
    ("cloud_m365", ('"UnifiedAuditLog"', '"Operation"')),
)
CLOUD_KINDS = ("cloud_aws", "cloud_azure", "cloud_gcp", "cloud_m365")
CLOUD_FIELDS = ("timestamp", "source", "service", "event", "actor", "src_ip", "user_agent", "detail")
CLOUD_HEAD_BYTES = 64 * 1024
CLOUD_DETAIL_CAP = 4 * 1024


def _gzip_first_member(raw: bytes, cap: int = CLOUD_HEAD_BYTES) -> bytes:
    """Decompress only the first gzip member, capped at `cap` output bytes."""
    try:
        return zlib.decompressobj(31).decompress(raw, cap)
    except zlib.error:
        return b""


def _cloud_head_bytes(raw: bytes) -> bytes:
    if raw[:2] == b"\x1f\x8b":
        return _gzip_first_member(raw)
    return raw[:CLOUD_HEAD_BYTES]


def _read_cloud_head(path: Path) -> bytes:
    try:
        with open(path, "rb") as f:
            # Gzip (by magic, not suffix): allow more compressed input than
            # the 64 KiB decompressed output cap.
            raw = f.read(2)
            if raw[:2] == b"\x1f\x8b":
                raw += f.read(1024 * 1024 - 2)
            else:
                raw += f.read(CLOUD_HEAD_BYTES - 2)
    except OSError:
        return b""
    return _cloud_head_bytes(raw)


def _detect_from_record(rec: dict) -> str | None:
    if "protoPayload" in rec:
        return "cloud_gcp"
    if "Records" in rec or ("eventSource" in rec and "eventName" in rec):
        return "cloud_aws"
    if "userPrincipalName" in rec and "appId" in rec:
        return "cloud_azure"  # Entra sign-in (source=entra at parse time)
    if "operationName" in rec and "caller" in rec:
        return "cloud_azure"
    if "Operation" in rec and ("UserId" in rec or "ClientIP" in rec):
        return "cloud_m365"
    return None


def _detect_from_text(text: str) -> str | None:
    if not text.strip():
        return None
    first_line = text.splitlines()[0] if text.splitlines() else ""
    low = first_line.lower()
    if "," in first_line and not first_line.lstrip().startswith(("{", "[")):
        # CSV header detection.
        if "eventtime" in low and "eventsource" in low:
            return "cloud_aws"
        if "timegenerated" in low and "operationname" in low:
            return "cloud_azure"
        if "createddatetime" in low and "userprincipalname" in low:
            return "cloud_azure"  # Entra sign-in CSV
        if "creationtime" in low and "operation" in low and "userid" in low:
            return "cloud_m365"
        if "timestamp" in low and "methodname" in low:
            return "cloud_gcp"
    if '"protoPayload"' in text:
        return "cloud_gcp"
    if '"Records"' in text and ('"eventSource"' in text or '"eventName"' in text):
        return "cloud_aws"
    if '"eventSource"' in text and '"eventName"' in text:
        return "cloud_aws"
    if '"userPrincipalName"' in text and '"appId"' in text:
        return "cloud_azure"  # Entra sign-in
    if '"operationName"' in text and '"caller"' in text:
        return "cloud_azure"
    if '"Operation"' in text and ('"UserId"' in text or '"ClientIP"' in text):
        return "cloud_m365"
    # Fallback: legacy shape markers (e.g. bare '"Records"' head in fixtures).
    for kind, markers in CLOUD_SHAPES:
        if any(m in text for m in markers):
            return kind
    return None


def cloud_detect(source, first_record=None) -> str | None:
    """Detect a cloud-log kind from the first 64 KiB (gzip: first member only).

    `source` may be a Path/str path, raw head bytes, or a text head.
    `first_record` (optional dict) refines detection when the head is ambiguous.
    Returns a cloud_* kind, or None for unknown formats."""
    head: bytes = b""
    if isinstance(source, (bytes, bytearray)):
        head = _cloud_head_bytes(bytes(source))
    elif isinstance(source, (str, Path)):
        p = Path(source)
        if p.is_file():
            head = _read_cloud_head(p)
        else:
            head = _cloud_head_bytes(str(source).encode("utf-8", errors="replace"))
    if head:
        kind = _detect_from_text(head.decode("utf-8", errors="replace"))
        if kind:
            return kind
    if isinstance(first_record, dict):
        return _detect_from_record(first_record)
    return None


def _str(v) -> str:
    return "" if v is None else str(v)


def _nested(d: dict, *keys):
    cur = d
    for k in keys:
        if not isinstance(cur, dict):
            return None
        cur = cur.get(k)
    return cur


def _detail(remaining: dict) -> str:
    try:
        text = json.dumps(remaining, sort_keys=True, default=str, ensure_ascii=False)
    except (TypeError, ValueError):
        text = str(remaining)
    return text[:CLOUD_DETAIL_CAP]


def _row(source: str, fields: dict, detail_src: dict, used: set) -> dict:
    return {
        "timestamp": _str(fields.get("timestamp")),
        "source": source,
        "service": _str(fields.get("service")),
        "event": _str(fields.get("event")),
        "actor": _str(fields.get("actor")),
        "src_ip": _str(fields.get("src_ip")),
        "user_agent": _str(fields.get("user_agent")),
        "detail": _detail({k: v for k, v in detail_src.items() if k not in used}),
    }


def _normalize_aws(rec: dict) -> dict:
    uid = rec.get("userIdentity") or {}
    actor = uid.get("arn") or uid.get("principalId") or _nested(uid, "sessionContext", "sessionIssuer", "userName") or uid.get("accountId") or ""
    return _row("aws", {
        "timestamp": rec.get("eventTime"), "service": rec.get("eventSource"),
        "event": rec.get("eventName"), "actor": actor,
        "src_ip": rec.get("sourceIPAddress"), "user_agent": rec.get("userAgent"),
    }, rec, {"eventTime", "eventSource", "eventName", "userIdentity", "sourceIPAddress", "userAgent"})


def _normalize_gcp(rec: dict) -> dict:
    pp = rec.get("protoPayload") or {}
    auth = pp.get("authenticationInfo") or {}
    meta = pp.get("requestMetadata") or {}
    resource = rec.get("resource") or {}
    return _row("gcp", {
        "timestamp": rec.get("timestamp"), "service": pp.get("serviceName") or resource.get("type") or "",
        "event": pp.get("methodName"), "actor": auth.get("principalEmail") or pp.get("actor") or "",
        "src_ip": meta.get("callerIp"), "user_agent": "",
    }, rec, {"timestamp", "protoPayload", "resource", "insertId", "logName"})


def _normalize_azure(rec: dict) -> dict:
    props = rec.get("properties") or {}
    ip = props.get("ipAddress") or props.get("callerIp") or rec.get("ipAddress") or ""
    return _row("azure", {
        "timestamp": rec.get("time") or rec.get("TimeGenerated"), "service": str(rec.get("operationName", "")).split("/")[0],
        "event": rec.get("operationName"), "actor": rec.get("caller"),
        "src_ip": ip, "user_agent": props.get("userAgent") or "",
    }, rec, {"time", "TimeGenerated", "operationName", "caller", "properties", "resourceGroupName", "correlationId"})


def _normalize_entra(rec: dict) -> dict:
    status = rec.get("status") or {}
    return _row("entra", {
        "timestamp": rec.get("createdDateTime") or rec.get("time"), "service": rec.get("appDisplayName") or "entra",
        "event": "signIn", "actor": rec.get("userPrincipalName"),
        "src_ip": rec.get("ipAddress"), "user_agent": rec.get("userAgent"),
    }, rec, {"createdDateTime", "time", "appDisplayName", "userPrincipalName", "ipAddress", "userAgent", "status", "id", "appId"})


def _normalize_m365(rec: dict) -> dict:
    detail = rec.get("DeviceDetail") or {}
    return _row("m365", {
        "timestamp": rec.get("CreationTime") or rec.get("TimeGenerated"), "service": rec.get("Workload") or "",
        "event": rec.get("Operation"), "actor": rec.get("UserId"),
        "src_ip": rec.get("ClientIP"), "user_agent": rec.get("UserAgent") or detail.get("UserAgent") or "",
    }, rec, {"CreationTime", "TimeGenerated", "Workload", "Operation", "UserId", "ClientIP", "UserAgent", "DeviceDetail"})


def _normalize_json_record(rec: dict) -> dict | None:
    if "protoPayload" in rec:
        return _normalize_gcp(rec)
    if "eventSource" in rec and "eventName" in rec:
        return _normalize_aws(rec)
    if "userPrincipalName" in rec and "appId" in rec:
        return _normalize_entra(rec)
    if "operationName" in rec:
        return _normalize_azure(rec)
    if "Operation" in rec and ("UserId" in rec or "ClientIP" in rec):
        return _normalize_m365(rec)
    return None


def _read_cloud_text(path: Path) -> str:
    try:
        raw = path.read_bytes()
    except OSError:
        return ""
    if raw[:2] == b"\x1f\x8b":
        try:
            # First gzip member only; trailing members are ignored.
            raw = zlib.decompressobj(31).decompress(raw)
        except zlib.error:
            return ""
    return raw.decode("utf-8", errors="replace")


def _parse_cloud_csv(path: Path, kind: str) -> list[dict]:
    rows = []
    try:
        reader = csv.DictReader(_read_cloud_text(path).splitlines())
    except csv.Error:
        return rows
    for raw in reader:
        if not raw or all(not v for v in raw.values() if v is not None):
            continue
        rec = {str(k): v for k, v in raw.items() if k}
        low = {k.lower(): v for k, v in rec.items()}
        if kind == "cloud_aws":
            rows.append(_row("aws", {
                "timestamp": low.get("eventtime"), "service": low.get("eventsource"),
                "event": low.get("eventname"), "actor": low.get("useridentity") or low.get("recipientaccountid"),
                "src_ip": low.get("sourceipaddress"), "user_agent": low.get("useragent"),
            }, rec, {"eventTime", "eventSource", "eventName", "userIdentity", "recipientAccountId", "sourceIPAddress", "userAgent"}))
        elif kind == "cloud_m365":
            rows.append(_row("m365", {
                "timestamp": low.get("creationtime"), "service": low.get("workload"),
                "event": low.get("operation"), "actor": low.get("userid"),
                "src_ip": low.get("clientip"), "user_agent": low.get("useragent"),
            }, rec, {"CreationTime", "Workload", "Operation", "UserId", "ClientIP", "UserAgent", "DeviceDetail"}))
        elif kind == "cloud_gcp":
            rows.append(_row("gcp", {
                "timestamp": low.get("timestamp"), "service": low.get("servicename"),
                "event": low.get("methodname"), "actor": low.get("principalemail") or low.get("actor"),
                "src_ip": low.get("callerip"), "user_agent": low.get("useragent"),
            }, rec, {"timestamp", "serviceName", "methodName", "principalEmail", "callerIp", "userAgent"}))
        else:  # cloud_azure; Entra CSVs carry createdDateTime/userPrincipalName
            if "userprincipalname" in low:
                rows.append(_row("entra", {
                    "timestamp": low.get("createddatetime"), "service": low.get("appdisplayname") or "entra",
                    "event": "signIn", "actor": low.get("userprincipalname"),
                    "src_ip": low.get("ipaddress"), "user_agent": low.get("useragent"),
                }, rec, {"createdDateTime", "appDisplayName", "userPrincipalName", "ipAddress", "userAgent", "appId"}))
                continue
            props = {}
            try:
                props = json.loads(low.get("properties") or "{}")
            except (json.JSONDecodeError, TypeError):
                props = {}
            rows.append(_row("azure", {
                "timestamp": low.get("timegenerated"), "service": low.get("resourceprovider") or str(low.get("operationname", "")).split("/")[0],
                "event": low.get("operationname"), "actor": low.get("caller"),
                "src_ip": props.get("ipAddress") if isinstance(props, dict) else "",
                "user_agent": props.get("userAgent") if isinstance(props, dict) else "",
            }, rec, {"TimeGenerated", "OperationName", "Caller", "ResourceProvider", "Properties", "ResourceGroupName", "CorrelationId"}))
    return rows


def _parse_cloud_json(path: Path) -> tuple[list[dict], bool]:
    text = _read_cloud_text(path)
    if not text.strip():
        return [], True
    records: list = []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    else:
        if isinstance(parsed, dict) and isinstance(parsed.get("Records"), list):
            records = parsed["Records"]
        elif isinstance(parsed, list):
            records = parsed
        elif isinstance(parsed, dict):
            records = [parsed]
    rows, bad = [], False
    for rec in records:
        if not isinstance(rec, dict):
            bad = True
            continue
        row = _normalize_json_record(rec)
        if row is None:
            bad = True
        else:
            rows.append(row)
    return rows, bad or not records


def _parse_cloud_file(path: Path) -> tuple[list[dict], list[str]]:
    kind = cloud_detect(path)
    if kind is None:
        return [], ["cloud_unrecognized"]
    head_line = _read_cloud_head(path).decode("utf-8", errors="replace").splitlines()[:1]
    is_csv = bool(head_line) and "," in head_line[0] and not head_line[0].lstrip().startswith(("{", "["))
    if is_csv or path.suffix.lower() == ".csv" or path.name.lower().endswith((".csv.gz", ".csv.gzip")):
        return _parse_cloud_csv(path, kind), []
    rows, bad = _parse_cloud_json(path)
    return rows, ["cloud_unrecognized"] if bad and not rows else []


def parse_cloud(source: Path, out_dir: Path | None = None) -> tuple[list[dict], list[str]]:
    """Parse cloud log(s) under `source` (file or tree) into normalized rows.

    Writes `<out_dir>/cloud_events.csv` when out_dir is given (header always
    written). Returns (rows, flags); unknown formats flag `cloud_unrecognized`
    instead of raising."""
    rows: list[dict] = []
    flags: list[str] = []
    files = [source] if source.is_file() else sorted(
        p for p in walk_all(source)
        if p.suffix.lower() in (".json", ".jsonl", ".csv", ".gz") and not p.name.lower().startswith("."))
    for p in files:
        try:
            r, f = _parse_cloud_file(p)
        except Exception as e:  # noqa: BLE001 — unknown format must not crash the mill
            logging.error("cloud parse %s: %s", p, e)
            r, f = [], ["cloud_unrecognized"]
        rows.extend(r)
        for flag in f:
            if flag not in flags:
                flags.append(flag)
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        with open(out_dir / "cloud_events.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(CLOUD_FIELDS))
            w.writeheader()
            w.writerows(rows)
    return rows, flags



def probe_header(path: Path, n: int = 8192) -> bytes:
    try:
        with open(path, "rb") as f:
            return f.read(n)
    except OSError:
        return b""


def probe_footer(path: Path, n: int = 512) -> bytes:
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            size = f.tell()
            f.seek(max(0, size - n))
            return f.read(n)
    except OSError:
        return b""


def probe_file(path: Path) -> tuple[str | None, list[str]]:
    """Magic first, extension second. Returns (kind, flags); kind None = no hit."""
    suffix = Path(path).suffix.lower()
    head = probe_header(path)
    # Magic beats extension — except ZIP-container signatures (AFF4, .vrz),
    # which are only meaningful under their own extension.
    for ext, (sig, kind) in MAGIC.items():
        if sig == b"PK\x03\x04" and ext != suffix:
            continue
        if head.startswith(sig):
            return kind, []
    if suffix in FOOTER_MAGIC:
        foot = probe_footer(path)
        if foot.startswith(FOOTER_MAGIC[suffix][0]):
            return FOOTER_MAGIC[suffix][1], []
    # Extension-only kinds have no magic to confirm.
    if suffix in RAW_DISK_SUFFIXES:
        return "disk_image", ["image_probe_required"]
    if suffix in MEMORY_SUFFIXES or suffix == ".dmp":
        return "memory_image", ["image_probe_required"]
    if suffix == ".vrz":
        return "velo_offline", []
    return None, []


LOOSE_SUFFIXES = frozenset({
    ".e01", ".ex01", ".aff", ".aff4", ".vhd", ".vhdx", ".vmdk", ".qcow2",
    ".vdi", ".dmg", ".raw", ".dd", ".img", ".mem", ".dmp", ".lime", ".vmem",
    ".vrz", ".json", ".jsonl", ".json.gz", ".csv", ".gz",
})
CLOUD_DIR_RE = re.compile(r"aws|azure|gcp|cloudtrail|entra|m365|cloud", re.I)


def classify_loose_file(path: Path) -> tuple[str | None, list[str]]:
    """Kind for a single loose evidence file, or (None, []) if unconfirmed.

    classify() walks a tree, so a lone file needs its own probe: magic /
    extension via probe_file() for images, cloud-shape markers for
    .json/.jsonl/.json.gz. A stray .json/.csv/.gz with no shape is not a
    collection. classify() is consulted first when the path is a directory
    (defensive — discover() only calls this for files).
    """
    if path.is_dir():
        kind = classify(path, path.name)
        return (kind, []) if kind != "unknown" else (None, [])
    kind, flags = probe_file(path)
    if kind:
        return kind, flags
    suffixes = "".join(path.suffixes).lower()
    if suffixes in (".json", ".jsonl", ".json.gz"):
        try:
            if suffixes == ".json.gz":
                import gzip
                with gzip.open(path, "rb") as f:
                    head = f.read(8192).decode("utf-8", errors="replace")
            else:
                head = probe_header(path).decode("utf-8", errors="replace")
        except (OSError, EOFError, ValueError):
            return None, []
        for cloud_kind, markers in CLOUD_SHAPES:
            if any(m in head for m in markers):
                return cloud_kind, []
    return None, []


def linux_marker_path(out_root: Path, name: str) -> Path:
    """Handoff guard: ftp_linux.py writes <collection>.linux.COMPLETE."""
    return out_root / f"{name}.linux.COMPLETE"


def queued_report(item: Path, name: str, kind: str, flags: list[str],
                  archive_sha256: str | None) -> dict:
    plan = plan_stages(kind)
    return {
        "script_version": SCRIPT_VERSION, "collection": name, "status": "queued",
        "host": name, "kind": kind, "archive": item.name,
        "archive_sha256": archive_sha256, "source": str(item),
        "extract": None, "results": None, "completed_at": utc_now(),
        "plan": plan, "flags": list(flags), "users": [], "user_count": 0,
        "conn_rows": 0, "sys_rows": 0, "history_rows": 0, "esxi_hits": 0,
        "linux_hits": 0, "windows": None,
        "digest": {"files": 1, "sha256": archive_sha256} if archive_sha256 else {"files": 0, "sha256": None},
    }


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def tree_digest(root: Path) -> dict:
    h = hashlib.sha256()
    files = sorted((p for p in walk_all(root) if not p.is_symlink()), key=lambda p: p.relative_to(root).as_posix())
    for p in files:
        h.update(p.relative_to(root).as_posix().encode())
        h.update(b"\x00")
        h.update(sha256_file(p).encode())
        h.update(b"\n")
    return {"files": len(files), "sha256": h.hexdigest()}


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def walk_all(root: Path):
    for dirpath, _dirnames, filenames in os.walk(root):
        for name in filenames:
            yield Path(dirpath) / name


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""


def sqlite_ro_uri(path: Path) -> str:
    return path.resolve().as_uri() + "?mode=ro"


def valid_component(name: str) -> bool:
    return (bool(name) and name not in (".", "..") and name == name.rstrip(" .")
            and not WIN_BAD.search(name) and not any(ord(c) < 32 for c in name)
            and not re.match(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\.|$)", name, re.I))


def safe_member_name(name: str) -> str | None:
    name = name.replace("\\", "/")
    if name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        return None
    parts = [part for part in name.split("/") if part not in ("", ".")]
    return "/".join(parts) if parts and all(valid_component(p) for p in parts) else None


def safe_collection_dir(root: Path, name: str) -> Path:
    if not valid_component(name):
        raise ValueError(f"invalid collection name: {name!r}")
    dest = root / name
    if dest.is_symlink() or (dest.exists() and not dest.is_dir()):
        raise ValueError(f"unsafe collection directory: {name!r}")
    return dest


def load_mill_config(path: Path | None) -> dict:
    if not path or not path.is_file():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}


def resolve_roots(args) -> tuple[Path, Path, Path, Path, str]:
    cfg = load_mill_config(Path(args.config) if args.config else None)
    source = args.source or cfg.get("source_root") or r"E:\data_ingest"
    unzip = args.unzip or cfg.get("unzip_root") or r"E:\Results\Extracted"
    out = args.out or cfg.get("output_root") or r"E:\Results\CSVOutput"
    db = args.db or cfg.get("case_db") or str(Path(out) / "ftp50.case.db")
    analyst = args.analyst or cfg.get("analyst") or ""
    return Path(source), Path(unzip), Path(out), Path(db), analyst


def acquire_lock(out: Path):
    # ponytail: OS file locks avoid PID reuse and check-then-write races; keep inode stable.
    out.mkdir(parents=True, exist_ok=True)
    handle = open(out / LOCK_NAME, "a+b")
    try:
        if os.name == "nt":
            import msvcrt
            handle.seek(0)
            if not handle.read(1):
                handle.write(b"0")
                handle.flush()
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return handle
    except OSError:
        handle.close()
        logging.info("IgnoreNew — another mill holds the lock. Exiting.")
        return None


def classify(extract: Path, archive_name: str = "") -> str:
    return classify_with_flags(extract, archive_name)[0]


def classify_with_flags(extract: Path, archive_name: str = "") -> tuple[str, list[str]]:
    # Magic-byte probe first: a loose disk/memory image (or a tree holding
    # one) is never an archive collection. Only evidence suffixes are probed.
    probe_suffixes = set(MAGIC) | set(FOOTER_MAGIC) | set(RAW_DISK_SUFFIXES) | set(MEMORY_SUFFIXES) | {".dmp"}
    for p in sorted(walk_all(extract), key=lambda q: q.as_posix()):
        if p.suffix.lower() in probe_suffixes:
            kind, flags = probe_file(p)
            if kind:
                return kind, flags
    paths = [p.as_posix().lower() for p in walk_all(extract)]
    name = archive_name.lower()
    uac = next((p for p in walk_all(extract) if p.name.lower() == "uac.log"), None)
    os_line = ""
    if uac:
        m = re.search(r"^os:\s*(\S+)", read_text(uac), re.I | re.M)
        if m:
            os_line = m.group(1).lower()
    uname = next((p for p in walk_all(extract) if "uname" in p.name.lower()), None)
    uname_txt = read_text(uname).lower() if uname else ""
    has_uac = any(p.endswith("uac.log") for p in paths) or name.startswith("uac-") or "uac-" in name
    has_velo = any("/results/" in p and p.endswith(".json") for p in paths) or any(p.endswith("collection.json") for p in paths)
    has_syn = any("synolog" in p for p in paths) or any(synology_label(p.split("/")[-1]) for p in paths)
    has_esx = any(p.endswith(x) for p in paths for x in ("vmkernel.log", "hostd.log", "shell.log")) or "-esxi-" in name or os_line == "esxi"
    has_mac = os_line in ("darwin", "macos", "osx") or uname_txt.startswith("darwin") or "-macos-" in name or "-darwin-" in name or any("/private/var/log" in p or "/library/logs" in p for p in paths)
    has_unix = os_line in ("freebsd", "openbsd", "netbsd", "solaris", "sunos", "aix", "netscaler") or uname_txt.startswith(("freebsd", "openbsd", "netbsd", "sunos")) or any("/var/adm/" in p for p in paths)
    if has_uac or has_syn or (has_esx and not has_velo):
        if has_syn:
            return "uac_synology", []
        if has_esx:
            return "uac_esxi", []
        if has_mac:
            return "uac_macos", []
        if has_unix:
            return "uac_unix", []
        if has_uac:
            return "uac_linux", []
    if has_mac and not has_velo:
        return "uac_macos", []
    if has_unix and not has_velo:
        return "uac_unix", []
    if has_velo:
        return "velo_windows", []
    if name.endswith(".vrz") or ".vrz" in name:
        return "velo_offline", []
    if any(p.endswith(RAW_WIN_SUFFIXES) or p.rsplit("/", 1)[-1] in RAW_WIN_BASENAMES
           or "/windows/system32/" in p for p in paths):
        return "velo_files", []
    # Cloud logs: shape first (JSON envelope markers), extension second.
    for p in walk_all(extract):
        if p.suffix.lower() in (".json", ".jsonl"):
            head = probe_header(p, 8192).decode("utf-8", errors="replace")
            for kind, markers in CLOUD_SHAPES:
                if any(m in head for m in markers):
                    return kind, []
    return "unknown", []


def extract_archive(src: Path, dest: Path) -> bool:
    if dest.is_symlink():
        return False
    dest.mkdir(parents=True, exist_ok=True)
    suf = "".join(src.suffixes).lower()
    try:
        if src.is_dir():
            shutil.copytree(src, dest, dirs_exist_ok=True)
            return True
        if suf.endswith((".zip", ".vrz")):
            with zipfile.ZipFile(src, "r") as z:
                if any(not safe_member_name(i.filename) for i in z.infolist()):
                    raise ValueError("unsafe archive member")
                for info in z.infolist():
                    if info.is_dir():
                        continue
                    rel = safe_member_name(info.filename)
                    target = dest.joinpath(*rel.split("/"))
                    target.parent.mkdir(parents=True, exist_ok=True)
                    if target.is_symlink() or not target.resolve().is_relative_to(dest.resolve()):
                        raise ValueError("unsafe extraction target")
                    with z.open(info) as src_f, open(target, "wb") as out_f:
                        shutil.copyfileobj(src_f, out_f)
            return True
        if any(suf.endswith(x) for x in (".tar", ".tar.gz", ".tgz", ".tar.bz2")):
            with tarfile.open(src, "r:*") as t:
                if any(m.isfile() and not safe_member_name(m.name) for m in t.getmembers()):
                    raise ValueError("unsafe archive member")
                for member in t.getmembers():
                    if not member.isfile():
                        continue
                    rel = safe_member_name(member.name)
                    target = dest.joinpath(*rel.split("/"))
                    target.parent.mkdir(parents=True, exist_ok=True)
                    if target.is_symlink() or not target.resolve().is_relative_to(dest.resolve()):
                        raise ValueError("unsafe extraction target")
                    src_f = t.extractfile(member)
                    if src_f is None:
                        continue
                    with src_f, open(target, "wb") as out_f:
                        shutil.copyfileobj(src_f, out_f)
            return True
    except Exception as e:
        logging.error("extract failed %s: %s", src, e)
        shutil.rmtree(dest)
        return False
    logging.error("unsupported archive %s", src)
    shutil.rmtree(dest)
    return False


def unzip_velo_offline(src: Path, dest: Path, velociraptor_exe: str | Path | None) -> tuple[bool, list[str]]:
    """Unzip a .vrz offline collection. With a velociraptor exe, use
    `velociraptor unzip <file> --dump_dir <dest>` (remaps container paths);
    otherwise fall back to plain zipfile extraction and flag that the
    remap did not run. Returns (ok, flags)."""
    exe = Path(velociraptor_exe) if velociraptor_exe else None
    if exe and exe.is_file():
        dest.mkdir(parents=True, exist_ok=True)
        try:
            proc = subprocess.run(
                [str(exe), "unzip", str(src), "--dump_dir", str(dest)],
                capture_output=True, text=True, timeout=3600,
            )
        except (OSError, subprocess.TimeoutExpired) as e:
            logging.error("velociraptor unzip failed %s: %s", src, e)
        else:
            if proc.returncode == 0 and any(dest.iterdir()):
                return True, []
            logging.error("velociraptor unzip rc=%s %s: %s", proc.returncode, src, proc.stderr[-500:])
    # Fallback: .vrz is a zip container; extract without path remapping.
    shutil.rmtree(dest, ignore_errors=True)
    ok = extract_archive(src, dest)
    return ok, ["velo_unzip_fallback", "remap_not_run"]


def copy_sqlite_trio(db_path: Path, tmp_dir: Path) -> Path:
    dest = tmp_dir / db_path.name
    shutil.copy2(db_path, dest)
    for suffix in ("-wal", "-shm"):
        sibling = db_path.with_name(db_path.name + suffix)
        if sibling.is_file():
            shutil.copy2(sibling, dest.with_name(dest.name + suffix))
    return dest


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _sqlite_cell(v):
    if isinstance(v, bytes):
        try:
            return v.decode("utf-8")
        except UnicodeDecodeError:
            return "0x" + v.hex()
    return v


def dump_sqlite(db_path: Path, dest: Path, label: str) -> dict[str, int]:
    """Dump EVERY user table of a SQLite DB to <dest>/<label>_<table>.csv.

    The DB is copied together with its -wal/-shm sidecars into a
    per-source scratch dir (so uncheckpointed WAL rows survive and a
    stale sidecar from another DB cannot leak in) and opened read-only.
    Returns {table: row_count}; empty tables still get a header-only CSV.
    """
    dest.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(str(db_path.resolve()).encode()).hexdigest()[:12]
    tmp = dest / "_sqlite_copy" / f"{digest}_{db_path.name}"
    tmp.mkdir(parents=True, exist_ok=True)
    copied = copy_sqlite_trio(db_path, tmp)
    counts: dict[str, int] = {}
    conn = None
    try:
        conn = sqlite3.connect(sqlite_ro_uri(copied), uri=True)
        conn.execute("PRAGMA query_only = ON")
        tables = [r[0] for r in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        for table in tables:
            try:
                cols = [r[1] for r in conn.execute(f"PRAGMA table_info({_quote_ident(table)})")]
                if not cols:
                    continue
                rows = [[_sqlite_cell(v) for v in r] for r in
                        conn.execute(f"SELECT * FROM {_quote_ident(table)}")]
                write_csv(dest / f"{label}_{table}.csv", cols, rows)
                counts[table] = len(rows)
            except Exception as e:
                logging.error("sqlite dump %s table %s: %s", db_path, table, e)
        return counts
    except Exception as e:
        logging.error("sqlite dump %s: %s", db_path, e)
        return counts
    finally:
        if conn is not None:
            conn.close()


def dump_synology_csv(extract: Path, dest: Path) -> dict[str, int]:
    """Dump every Synology SQLite DB under extract; {label: total rows}."""
    counts: dict[str, int] = {}
    used: set[str] = set()
    for p in sorted(walk_all(extract), key=lambda q: q.as_posix()):
        label = synology_label(p.name)
        if not label:
            continue
        out_label = label
        if out_label in used:  # same label from a second file: disambiguate
            parent = _syn_label(p.parent.name) if p.parent.name not in ("", ".") else ""
            for cand in (f"{label}_{parent}" if parent else "", f"{label}_{_syn_label(p.name.lstrip('.'))}"):
                if cand and cand not in used:
                    out_label = cand
                    break
            else:
                n = 2
                while f"{label}_{n}" in used:
                    n += 1
                out_label = f"{label}_{n}"
        used.add(out_label)
        per_table = dump_sqlite(p, dest, out_label)
        counts[out_label] = counts.get(out_label, 0) + sum(per_table.values())
    return counts


def resolve_host(extract: Path, archive_name: str) -> str:
    for p in walk_all(extract):
        if p.name.lower() == "collection.json":
            try:
                j = json.loads(read_text(p))
                return j.get("hostname") or j.get("Fqdn") or archive_name
            except json.JSONDecodeError:
                pass
        if p.name.lower() == "uac.log":
            m = re.search(r"^hostname:\s*(\S+)", read_text(p), re.I | re.M)
            if m:
                return m.group(1)
        if p.name.lower() == "hostname":
            h = read_text(p).strip().split()[0]
            if h:
                return h
    name = Path(archive_name).name
    name = re.sub(r"\.(tar\.gz|tgz|zip|tar)$", "", name, flags=re.I)
    name = re.sub(r"^uac-", "", name, flags=re.I)
    name = re.sub(r"-linux-.*|-esxi-.*|-macos-.*|-darwin-.*|-freebsd-.*$", "", name, flags=re.I)
    return name or "unknown-host"


def parse_history(extract: Path, host: str) -> list[dict]:
    rows = []
    for p in walk_all(extract):
        shell = HISTORY_NAMES.get(p.name.lower())
        if not shell:
            continue
        posix = p.as_posix()
        user = "root" if "/root/" in posix.replace("\\", "/") else "unknown"
        m = re.search(r"/(?:home|Users)/([^/]+)/", posix.replace("\\", "/"))
        if m:
            user = m.group(1)
        for i, line in enumerate(read_text(p).splitlines(), 1):
            if not line.strip() or line.startswith("#"):
                continue
            rows.append({"host": host, "user": user, "shell": shell, "path": str(p), "lineNo": i, "command": line})
    return rows


AUTH_RE = [
    ("ssh_accepted", re.compile(r"Accepted (?:password|publickey) for (\S+) from (\S+)", re.I)),
    ("ssh_failed", re.compile(r"Failed password for(?: invalid user)? (\S+) from (\S+)", re.I)),
    ("sudo", re.compile(r"sudo:\s+(\S+)\s*:", re.I)),
]
WEB_RE = re.compile(r"\.(?:php|jsp|aspx)\b.*(?:cmd=|exec=)", re.I)


def linux_family(path: Path) -> bool:
    b = path.name.lower()
    return bool(re.search(r"auth\.log|secure|syslog|messages|audit|nginx|access\.log|cron|system\.log|install\.log|synoscgi", b))


def parse_linux_logs(extract: Path) -> list[dict]:
    hits = []
    for p in walk_all(extract):
        if not linux_family(p):
            continue
        for i, line in enumerate(read_text(p).splitlines(), 1):
            for rule, cre in AUTH_RE:
                m = cre.search(line)
                if m:
                    hits.append({"log": str(p), "rule": rule, "user": m.group(1), "ip": m.group(2) if m.lastindex and m.lastindex >= 2 else "", "excerpt": line[:180], "lineNo": i})
                    break
            else:
                if WEB_RE.search(line):
                    hits.append({"log": str(p), "rule": "webshell", "user": "", "ip": "", "excerpt": line[:180], "lineNo": i})
    return hits


def parse_esxi(extract: Path) -> list[dict]:
    hits = []
    rules = [
        ("shell_cmd", re.compile(r"shell\[\d+\]:.*(?:vim-cmd|esxcli|chmod)", re.I)),
        ("ssh_enable", re.compile(r"SSH.*(enabled|started)", re.I)),
        ("root_login", re.compile(r"Accepted.*?root", re.I)),
    ]
    for p in walk_all(extract):
        if p.name.lower() not in ESXI_LOGS:
            continue
        for i, line in enumerate(read_text(p).splitlines(), 1):
            for rule, cre in rules:
                if cre.search(line):
                    hits.append({"log": str(p), "rule": rule, "excerpt": line[:180], "lineNo": i})
                    break
    return hits


def collect_users(extract: Path, extra: list[str]) -> list[dict]:
    found: dict[str, dict] = {}
    def add(name: str, src: str, priv: bool = False, account: bool = False):
        n = name.strip()
        if not n or n.lower() in SKIP_USERS or len(n) > 32:
            return
        if not re.match(r"^[A-Za-z0-9._-]+$", n):
            return
        key = n.lower()
        cur = found.setdefault(key, {"name": n, "sources": [], "privileged": False, "kind": "observed"})
        if src not in cur["sources"]:
            cur["sources"].append(src)
        cur["privileged"] = cur["privileged"] or priv or key in PRIV
        if account:
            cur["kind"] = "account"
    for p in walk_all(extract):
        if p.name.lower() in ("passwd", "passwd-"):
            for line in read_text(p).splitlines():
                parts = line.split(":")
                if len(parts) < 3:
                    continue
                try:
                    uid = int(parts[2])
                except ValueError:
                    continue
                if uid == 0 or uid >= 500:
                    add(parts[0], "passwd", uid == 0, True)
    for n in extra:
        add(n, "log")
    return sorted(found.values(), key=lambda x: x["name"].lower())


def write_rows(path: Path, rows: list[dict]) -> None:
    if not rows:
        return
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


CASE_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS collections (
  id TEXT PRIMARY KEY, host TEXT NOT NULL, kind TEXT NOT NULL, archive TEXT,
  report_json TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS fleet_users (
  name TEXT PRIMARY KEY, hosts TEXT, sources TEXT, privileged INTEGER
);
"""


def open_case_db(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.executescript(CASE_SCHEMA)
    conn.execute("INSERT OR REPLACE INTO meta(key,value) VALUES('version',?)", (SCRIPT_VERSION,))
    conn.commit()
    return conn


def collection_stem(item: Path) -> str:
    name = item.name
    if item.is_file():
        for ext in (".tar.gz", ".tar.bz2", ".tgz", ".tar", ".zip",
                    ".e01", ".ex01", ".aff4", ".aff", ".vhdx", ".qcow2",
                    ".vdi", ".vmdk", ".vhd", ".dmg", ".raw", ".dd", ".img",
                    ".mem", ".dmp", ".lime", ".vmem", ".vrz",
                    ".json.gz", ".jsonl", ".json", ".csv.gz", ".csv"):
            if name.lower().endswith(ext):
                return name[:-len(ext)]
    return name


def validate_collection_keys(items: list[Path]) -> None:
    seen: set[str] = set()
    for item in items:
        name = collection_stem(item)
        if not valid_component(name) or name.casefold() in seen:
            raise ValueError(f"invalid or colliding collection name: {name!r}")
        seen.add(name.casefold())


def failed_report(item: Path, exc: Exception) -> dict:
    report = {"collection": collection_stem(item), "status": "failed",
            "error": type(exc).__name__, "host": collection_stem(item),
            "kind": "unknown", "users": [], "archive": item.name}
    if item.is_file():
        try: report["archive_sha256"] = sha256_file(item)
        except OSError: pass
    return report


def write_marker(dest: Path, report: dict) -> None:
    marker = dest / STAGE_MARKER
    if marker.is_symlink():
        raise ValueError("unsafe completion marker")
    marker.write_text(json.dumps(report, indent=2), encoding="utf-8")


def archive_prior_output(dest: Path) -> Path | None:
    # ponytail: rename is the whole archive — no copy, no zipping; stale evidence survives overwrite.
    if not dest.is_dir():
        return None
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    target = dest.with_name(f"{dest.name}.pre-{stamp}")
    n = 1
    while target.exists():
        target = dest.with_name(f"{dest.name}.pre-{stamp}-{n}")
        n += 1
    os.rename(dest, target)
    return target


def prior_kind(extract: Path, dest: Path, archive_name: str) -> str | None:
    """Kind of the previous run's evidence, for force-reprocess decisions."""
    if extract.exists():
        return classify(extract, archive_name)
    try:
        return json.loads((dest / STAGE_MARKER).read_text(encoding="utf-8")).get("kind")
    except (OSError, json.JSONDecodeError, AttributeError):
        return None


def process_one(item: Path, unzip_root: Path, out_root: Path, force_reprocess: bool = False,
                velociraptor_exe: str | Path | None = None) -> dict:
    name = collection_stem(item)
    if item.is_symlink():
        raise ValueError("symlink collection is not supported")
    archive_sha256 = sha256_file(item) if item.is_file() else None
    extract = safe_collection_dir(unzip_root, name)
    dest = safe_collection_dir(out_root, name)
    # Re-queue guard: the Linux worker already finished this collection.
    # Return its stored report instead of queueing a second time.
    if not force_reprocess:
        for guard in (linux_marker_path(out_root, name), dest / f"{name}.linux.COMPLETE"):
            if guard.is_file():
                try:
                    stored = json.loads(guard.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    stored = None
                if isinstance(stored, dict):
                    stored.setdefault("collection", name)
                    stored.setdefault("kind", "disk_image")
                    return stored
    # Loose disk/memory images: hash in place, queue, never extract.
    if item.is_file():
        loose_kind, loose_flags = classify_loose_file(item)
        if loose_kind in ("disk_image", "memory_image"):
            dest.mkdir(parents=True, exist_ok=True)
            report = queued_report(item, name, loose_kind, loose_flags, archive_sha256)
            report["results"] = str(dest)
            write_marker(dest, report)
            # Handoff copy at out/<collection>.COMPLETE (plan §2 contract).
            (out_root / f"{name}.COMPLETE").write_text(
                json.dumps(report, indent=2), encoding="utf-8")
            return report
    velo_flags: list[str] = []
    if item.is_file():
        if force_reprocess and prior_kind(extract, dest, item.name) not in WINDOWS_KINDS:
            # ponytail: velo force (rmtree + re-extract + marker clear) is owned by the
            # v4.9 Windows pipeline; only UAC/Unix kinds are refreshed here.
            archive_prior_output(dest)
            if extract.exists():
                shutil.rmtree(extract)
        if not extract.exists():
            if item.suffix.lower() == ".vrz":
                ok, velo_flags = unzip_velo_offline(item, extract, velociraptor_exe)
            else:
                ok = extract_archive(item, extract)
            if not ok:
                report = {"collection": name, "status": "failed", "stage": "extract",
                          "error": "extract_failed", "host": name,
                          "kind": "unknown", "users": [], "archive": item.name,
                          "archive_sha256": archive_sha256}
                dest.mkdir(parents=True, exist_ok=True)
                write_marker(dest, report)
                return report
    else:
        if force_reprocess:
            if classify(item, item.name) != "velo_windows":
                archive_prior_output(dest)
            if extract.is_dir() and extract.resolve() != item.resolve():
                shutil.rmtree(extract)
        extract = item if not extract.exists() else extract
        if item.is_dir() and not (unzip_root / name).exists():
            extract = item
    kind, kind_flags = classify_with_flags(extract, item.name)
    if kind in ("disk_image", "memory_image"):
        # Image inside an archive/dir: queue (no UAC/Windows parsing) and
        # return; extraction already happened for archives, loose files
        # never reach here. Same queued-marker shape as the loose path.
        dest.mkdir(parents=True, exist_ok=True)
        report = queued_report(item, name, kind, kind_flags, archive_sha256)
        report["results"] = str(dest)
        report["extract"] = str(extract)
        report["digest"] = tree_digest(extract)
        write_marker(dest, report)
        (out_root / f"{name}.COMPLETE").write_text(
            json.dumps(report, indent=2), encoding="utf-8")
        return report
    host = resolve_host(extract, item.name)
    # ponytail: dest is keyed by collection-name (stem), per CGL .1 C1 — hostname stays metadata
    dest.mkdir(parents=True, exist_ok=True)
    plan = plan_stages(kind)
    report: dict = {
        "script_version": SCRIPT_VERSION, "collection": name, "status": "ok",
        "host": host, "kind": kind, "archive": item.name, "archive_sha256": archive_sha256,
        "source": str(item), "extract": str(extract), "results": str(dest),
        "completed_at": utc_now(), "plan": plan, "users": [], "user_count": 0,
        "conn_rows": 0, "sys_rows": 0, "history_rows": 0, "esxi_hits": 0, "linux_hits": 0,
        "windows": None,
    }
    report["digest"] = tree_digest(extract)
    extra: list[str] = []
    if kind in WINDOWS_KINDS:
        report["windows"] = "queued"
        if velo_flags:
            report["flags"] = velo_flags
        users = collect_users(extract, extra)
        report["users"] = users
        report["user_count"] = len(users)
        return report
    if plan["synology_sqlite"] == "run":
        syn_counts = dump_synology_csv(extract, dest)
        report["synology_counts"] = syn_counts
        report["conn_rows"] = syn_counts.get("SYNOCONNDB", 0)
        report["sys_rows"] = syn_counts.get("SYNOSYSDB", 0) + syn_counts.get("SYNOSYSLOGDB", 0)
    if plan["esxi_logs"] == "run":
        hits = parse_esxi(extract)
        report["esxi_hits"] = len(hits)
        write_rows(dest / "esxi_signals.csv", hits)
    if plan["linux_common"] == "run":
        hist = parse_history(extract, host)
        report["history_rows"] = len(hist)
        write_rows(dest / "shell_history.csv", hist)
        extra.extend(h["user"] for h in hist)
    if plan["linux_logs"] == "run":
        linux = parse_linux_logs(extract)
        report["linux_hits"] = len(linux)
        write_rows(dest / "linux_ir_signals.csv", linux)
        extra.extend(h.get("user", "") for h in linux)
    users = collect_users(extract, extra)
    report["users"] = users
    report["user_count"] = len(users)
    write_marker(dest, report)
    return report


def copy_hayabusa_into_hosts(out_root: Path, summaries: list[dict]) -> None:
    haya_dir = out_root / "_hayabusa"
    if not haya_dir.is_dir():
        return
    by_stem = {collection_stem(Path(s["source"])): s for s in summaries if s.get("source")}
    for csv_path in haya_dir.glob("*.csv"):
        if csv_path.name.lower().startswith("bulk"):
            continue
        s = by_stem.get(csv_path.stem)
        if not s:
            continue
        dest = safe_collection_dir(out_root, s["collection"]) / "hayabusa.csv"
        dest.parent.mkdir(parents=True, exist_ok=True)
        try:
            if dest.is_symlink():
                raise ValueError("unsafe hayabusa output")
            shutil.copy2(csv_path, dest)
        except (OSError, ValueError) as e:
            logging.warning("copy hayabusa %s: %s", csv_path, e)


def discover(source: Path) -> list[Path]:
    if not source.exists():
        return []
    # Single-file source: that file only, never its siblings.
    if source.is_file():
        if source.suffix.lower() in (".zip", ".vrz", ".tar", ".tar.gz", ".tgz", ".tar.bz2") \
                or (not source.is_symlink() and classify_loose_file(source)[0]):
            return [source]
        return []
    items = []
    seen = set()
    def add(p: Path):
        key = str(p.resolve()) if p.exists() else str(p)
        if key in seen:
            return
        seen.add(key)
        items.append(p)
    roots = [source]
    for root in roots:
        if not root.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            current = Path(dirpath)
            depth = len(current.relative_to(root).parts) if current != root else 0
            if depth >= 4:
                dirnames[:] = []
            if current != root and "collection" in current.name.lower():
                add(current)
            for filename in filenames:
                low = filename.lower()
                p = current / filename
                suf = "".join(p.suffixes).lower()
                if suf.endswith((".zip", ".vrz", ".tar", ".tar.gz", ".tgz", ".tar.bz2")):
                    add(p)
                elif p.is_file() and not p.is_symlink():
                    # Loose evidence: accept only when a probe confirms a
                    # kind (magic / extension / cloud shape). Stray
                    # notes.json / .csv / .gz are never collections.
                    if any(suf == s or suf.endswith(s) for s in LOOSE_SUFFIXES):
                        kind, _flags = classify_loose_file(p)
                        if kind:
                            add(p)
    if source.is_dir():
        for p in source.iterdir():
            if p.name.startswith("."):
                continue
            if p.is_dir():
                add(p)
    return items


def load_windows():
    import importlib.util
    path = Path(__file__).resolve().parent / "ftp_windows.py"
    spec = importlib.util.spec_from_file_location("ftp_windows", path)
    if spec is None or spec.loader is None:
        raise ImportError("ftp_windows.py missing next to ftp_5_0.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def main() -> int:
    p = argparse.ArgumentParser(description=f"CGL {SCRIPT_VERSION} — Collection Grind Ledger")
    p.add_argument("--config", default=None)
    p.add_argument("--source", default=None)
    p.add_argument("--unzip", default=None)
    p.add_argument("--out", default=None)
    p.add_argument("--db", default=None)
    p.add_argument("--analyst", default=None)
    p.add_argument("--non-interactive", "-ni", action="store_true")
    p.add_argument("--setup", action="store_true")
    p.add_argument("--recmd", action="store_true")
    p.add_argument("--hayabusa", action="store_true")
    p.add_argument("--bulk-hayabusa", action="store_true")
    p.add_argument("--ez", action="store_true")
    p.add_argument("--ez-tools-dir", dest="ez_tools_dir", default=None, help="Directory containing EZ Tool exes")
    p.add_argument("--force-reprocess", action="store_true")
    p.add_argument("--version", action="store_true", help="print version and exit")
    p.add_argument("--doctor", action="store_true", help="check tools and exit")
    p.add_argument("--workers", type=int, default=None)
    p.add_argument("--verbose", "-v", action="store_true")
    p.add_argument("--7zip", dest="sevenzip", default=None, help="Path to 7z.exe")
    p.add_argument("--recmd-exe", dest="recmd_exe", default=None, help="Path to RECmd.exe")
    p.add_argument("--hayabusa-dir", dest="hayabusa_dir", default=None, help="Hayabusa folder or hayabusa*.exe")
    p.add_argument("--hayabusa-out", dest="hayabusa_out", default=None, help="Hayabusa output folder")
    p.add_argument("--kroll", dest="kroll_batch", default=None, help="Path to Kroll_Batch.reb")
    p.add_argument("--velociraptor-exe", dest="velociraptor_exe", default=None, help="Path to velociraptor exe (for .vrz offline unzip)")
    args = p.parse_args()
    if args.version:
        print(SCRIPT_VERSION); return 0
    if args.doctor:
        checks = {"python>=3.11": sys.version_info >= (3, 11), "7zip": bool(shutil.which("7z") or shutil.which("7za"))}
        if args.out:
            try:
                Path(args.out).mkdir(parents=True, exist_ok=True); checks["out_writable"] = True
            except OSError: checks["out_writable"] = False
        print(json.dumps({"version": SCRIPT_VERSION, "checks": checks}, indent=2))
        return 0 if all(checks.values()) else 1
    if not args.source or not args.out:
        args.non_interactive = True
    logging.basicConfig(level=logging.INFO, format="%(asctime)s | %(levelname)s | %(message)s")
    script_dir = Path(__file__).parent.resolve()
    config_path = Path(args.config).resolve() if args.config else (script_dir / "ftp50.json")
    if not config_path.exists():
        alt = script_dir / "velo_triage_config.json"
        if alt.exists():
            config_path = alt
    cfg = load_mill_config(config_path)
    if args.setup:
        win = load_windows()
        win.run_setup(config_path, script_dir, cfg)
        return 0
    source, unzip, out, db, analyst = resolve_roots(args)
    logging.info("CGL mill host=%s collections=%s extract=%s results=%s db=%s", os.name, source, unzip, out, db)
    unzip.mkdir(parents=True, exist_ok=True)
    out.mkdir(parents=True, exist_ok=True)
    lock = acquire_lock(out)
    if lock is None:
        print(json.dumps({"version": SCRIPT_VERSION, "status": "ignored", "reason": "IgnoreNew"}))
        return 0
    handler = None
    try:
        # ponytail: log only for the lock owner; always release it and the handler.
        logs_dir = out / "logs"
        logs_dir.mkdir(parents=True, exist_ok=True)
        handler = logging.FileHandler(logs_dir / "mill.log", encoding="utf-8")
        logging.getLogger().addHandler(handler)
        items = discover(source)
        validate_collection_keys(items)
        logging.info("unattended: %s collections (auto-select stages)", len(items))
        summaries = []
        for item in items:
            try:
                summaries.append(process_one(
                    item, unzip, out, force_reprocess=args.force_reprocess,
                    velociraptor_exe=getattr(args, "velociraptor_exe", None) or cfg.get("velociraptor_exe"),
                ))
            except Exception as exc:
                name = collection_stem(item)
                logging.error("collection %s failed: %s", name, exc)
                fail_report = failed_report(item, exc)
                dest = safe_collection_dir(out, name)
                dest.mkdir(parents=True, exist_ok=True)
                write_marker(dest, fail_report)
                summaries.append(fail_report)
        velo_items = [Path(s["source"]) for s in summaries if s.get("kind") in WINDOWS_KINDS and s.get("source")]
        windows_report = None
        if velo_items:
            win = load_windows()
            args.source = str(source)
            args.unzip = str(unzip)
            args.out = str(out)
            # load_paths_from_config uses unzip_root from cfg — inject
            cfg = {
                **cfg,
                "source_root": str(source),
                "unzip_root": str(unzip),
                "output_root": str(out),
                "log_root": str(out / "logs"),
            }
            if getattr(args, "sevenzip", None):
                cfg["sevenzip_exe"] = args.sevenzip
            if getattr(args, "recmd_exe", None):
                cfg["recmd_exe"] = args.recmd_exe
            if getattr(args, "hayabusa_dir", None):
                cfg["hayabusa_dir"] = args.hayabusa_dir
            if getattr(args, "hayabusa_out", None):
                cfg["hayabusa_out"] = args.hayabusa_out
            if getattr(args, "kroll_batch", None):
                cfg["kroll_batch_reb"] = args.kroll_batch
            if getattr(args, "velociraptor_exe", None):
                cfg["velociraptor_exe"] = args.velociraptor_exe
            if getattr(args, "ez", False):
                cfg["do_ez"] = True
            if getattr(args, "ez_tools_dir", None):
                cfg["ez_tools_dir"] = args.ez_tools_dir
            windows_report = win.run_velo_windows(velo_items, cfg, config_path, script_dir, args)
            copy_hayabusa_into_hosts(out, summaries)
            for s in summaries:
                if s.get("kind") in WINDOWS_KINDS:
                    s["windows"] = "v4.9"
                    stage_state = windows_report.get("collections", {}).get(s["collection"], {})
                    s["windows_stages"] = stage_state
                    if any(value == "failed" for value in stage_state.values()) or any(
                        e.get("collection") == s["collection"] for e in windows_report.get("errors", [])
                    ):
                        s["status"] = "failed"
                    # Files-only / offline drops have no server JSON: JSON->CSV
                    # stays skipped; EZ + RECmd + Hayabusa still run.
                    s["plan"]["json_csv"] = "run" if s.get("kind") == "velo_windows" else "skip"
                    s["plan"]["recmd"] = "run"
                    s["plan"]["hayabusa"] = "run"
                    s["plan"]["ez_tools"] = "run"
                    s["plan"]["velo_unzip"] = "run" if s.get("kind") == "velo_offline" else "skip"
                    dest = safe_collection_dir(out, s["collection"])
                    dest.mkdir(parents=True, exist_ok=True)
                    write_marker(dest, s)
        index_path = out / "case_index.json"
        try:
            prior_index = json.loads(index_path.read_text(encoding="utf-8"))
            if not isinstance(prior_index, list): prior_index = []
        except (OSError, json.JSONDecodeError):
            prior_index = []
        merged = {r.get("collection"): r for r in prior_index if isinstance(r, dict) and r.get("collection")}
        seen_now = set()
        for s in summaries:
            if s.get("collection"): seen_now.add(s["collection"])
            merged[s.get("collection")] = s
        for key, r in merged.items():
            if key not in seen_now:
                r = dict(r); r["stale"] = True; merged[key] = r
        summaries = [merged[k] for k in merged]
        index_path.write_text(json.dumps(summaries, indent=2), encoding="utf-8")
        fleet: dict[str, dict] = {}
        for s in summaries:
            for u in s.get("users") or []:
                key = str(u.get("name", "")).lower()
                if not key:
                    continue
                cur = fleet.setdefault(key, {"name": u["name"], "hosts": [], "privileged": False, "sources": []})
                if s.get("host") and s["host"] not in cur["hosts"]:
                    cur["hosts"].append(s["host"])
                cur["privileged"] = cur["privileged"] or bool(u.get("privileged"))
                for src in u.get("sources") or []:
                    if src not in cur["sources"]:
                        cur["sources"].append(src)
        write_csv(out / "assets.csv", ["hostname", "kind", "user_count", "archive"],
                  [[s.get("host", ""), s.get("kind", ""), s.get("user_count", 0), s.get("archive", "")] for s in summaries])
        write_csv(out / "users.csv", ["user", "hosts", "host_count", "privileged", "sources"],
                  [[u["name"], "; ".join(u["hosts"]), len(u["hosts"]), "yes" if u["privileged"] else "", "; ".join(u["sources"])]
                   for u in sorted(fleet.values(), key=lambda x: (-len(x["hosts"]), x["name"]))])
        conn = open_case_db(db)
        try:
            for s in summaries:
                # ponytail: id is the collection-name key per .1 C1; host stays a column
                row_id = s.get("collection") or s.get("host")
                conn.execute(
                    "INSERT OR REPLACE INTO collections(id,host,kind,archive,report_json,updated_at) VALUES(?,?,?,?,?,?)",
                    (row_id, s.get("host"), s.get("kind"), s.get("archive"), json.dumps(s), utc_now()),
                )
            for u in sorted(fleet.values(), key=lambda x: x["name"]):
                conn.execute("INSERT OR REPLACE INTO fleet_users(name,hosts,sources,privileged) VALUES(?,?,?,?)",
                             (u["name"], "; ".join(u["hosts"]), "; ".join(u["sources"]), 1 if u["privileged"] else 0))
            conn.commit()
        finally:
            conn.close()
        failed = any(s.get("status") == "failed" for s in summaries)
        print(json.dumps({"version": SCRIPT_VERSION, "host_os": os.name, "collections": len(summaries),
                          "status": "failed" if failed else "ok", "windows": windows_report,
                          "paths": {"source": str(source), "unzip": str(unzip), "out": str(out), "db": str(db)}}, indent=2))
        return 1 if failed else 0
    finally:
        if handler is not None:
            logging.getLogger().removeHandler(handler)
            handler.close()
        lock.close()


if __name__ == "__main__":
    raise SystemExit(main())
