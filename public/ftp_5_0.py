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
from datetime import datetime, timedelta, timezone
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

# Browser SQLite basenames (lowercase). Header-gated everywhere; Login Data,
# Web Data and key4.db are intentionally absent (never parsed by this stage).
BROWSER_BASENAMES = frozenset({"history", "history.db", "cookies", "cookies.sqlite", "places.sqlite"})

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


def plan_stages(kind: str, *, format: str | None = None) -> dict[str, str]:
    plan = {s: "skip" for s in CORE + WINDOWS_STAGES + UAC_STAGES + NEW_STAGES
            + ("image_probe", "sleuth_kit", "volatility", "plaso_timeline", "cloud_jsonl", "linux")
            + ("pcap_summary", "flow_parse", "zeek_parse", "email_parse", "browser_sqlite",
               "mobile_parse", "identity_logs", "container_inventory", "database_dump",
               "network_logs")}
    for s in CORE:
        plan[s] = "run"
    # R2 evidence-expansion stubs: classify+digest only; own stage queued.
    _evidence_stage = {
        "network_pcap": "pcap_summary", "network_flow": "flow_parse", "zeek": "zeek_parse",
        "email_mailbox": "email_parse", "browser_artifacts": "browser_sqlite",
        "mobile_backup": "mobile_parse",
        "container_image": "container_inventory", "database": "database_dump",
    }
    if kind in ("network_flow", "zeek"):
        # I2: stdlib flow/zeek parse runs on the Windows mill via the
        # shared network_logs stage. No Windows/UAC/EZ/cloud stage runs.
        plan["network_logs"] = "run"
    elif kind == "browser_artifacts":
        # I4: stdlib sqlite3 parser runs on the Windows mill (read-only copy,
        # allowlisted tables only). No Windows/UAC/EZ/cloud stage runs.
        plan["browser_sqlite"] = "run"
    elif kind == "email_mailbox":
        # I3: stdlib email parse runs on the mill for .mbox/.eml; binary
        # PST/OST/EDB/MSG files are queued per-file by parse_email_*.
        plan["email_parse"] = "run"
    elif kind == "database" and format == "sql_dump":
        # I8: SQL dumps are queued (row content is worker/analyst-gated);
        # the mill only names CREATE TABLEs. SQLite runs on the mill.
        plan["database_dump"] = "queued"
    elif kind == "identity_logs":
        # I6: stdlib JSON/JSONL/CSV parser runs on the Windows mill.
        plan["identity_logs"] = "run"
    elif kind == "database":
        plan["database_dump"] = "run"
    elif kind in _evidence_stage:
        plan[_evidence_stage[kind]] = "queued"
    elif kind == "disk_image":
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
    if "initiatedBy" in rec and "operationName" in rec:
        return None  # Entra directory audit -> identity_logs, not cloud_azure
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
    if _identity_provider_from_text(text):
        return None  # identity_logs wins over cloud_* shapes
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



# --- identity_logs (I6): Okta / Google Workspace / Entra directory audit ---
# Shape detection only (first 64 KiB, like cloud); stdlib JSON/JSONL/CSV
# parse runs on the Windows mill. Identity shapes win over cloud_* shapes:
# initiatedBy+operationName is Entra directory audit, not cloud_azure
# (operationName+caller alone stays cloud_azure).
IDENTITY_FIELDS = ("collection", "source_file", "sha256", "ts", "actor",
                   "action", "target", "ip", "result", "source", "detail")
IDENTITY_DETAIL_CAP = 4 * 1024
_SECRET_KEY_RE = re.compile(
    r"(?i)(token|secret|password|passwd|api[_-]?key|access[_-]?key|"
    r"authorization|credential|private[_-]?key|client[_-]?secret|"
    r"session[_-]?id|refresh[_-]?token|access[_-]?token)")
_SECRET_VALUE_RE = re.compile(
    r"(?i)\b(Bearer\s+\S+|(?:access_token|refresh_token|api_key|secret|password)"
    r"\s*[:=]\s*\"?[^\s\",}]+)")


def _redact(v):
    if isinstance(v, dict):
        return {k: ("[REDACTED]" if _SECRET_KEY_RE.search(str(k)) else _redact(x))
                for k, x in v.items()}
    if isinstance(v, list):
        return [_redact(x) for x in v]
    return v


def _identity_detail(remaining: dict) -> str:
    try:
        text = json.dumps(_redact(remaining), sort_keys=True, default=str, ensure_ascii=False)
    except (TypeError, ValueError):
        text = str(remaining)
    return _SECRET_VALUE_RE.sub("[REDACTED]", text)[:IDENTITY_DETAIL_CAP]


def _identity_row(collection, source_file, sha256, fields, detail_src, used, source):
    return {
        "collection": collection, "source_file": source_file, "sha256": sha256,
        "ts": _str(fields.get("ts")), "actor": _str(fields.get("actor")),
        "action": _str(fields.get("action")), "target": _str(fields.get("target")),
        "ip": _str(fields.get("ip")), "result": _str(fields.get("result")),
        "source": source,
        "detail": _identity_detail({k: v for k, v in detail_src.items() if k not in used}),
    }


def _first_target(rec: dict):
    targets = rec.get("target")
    if isinstance(targets, list) and targets and isinstance(targets[0], dict):
        return targets[0].get("id") or targets[0].get("displayName") or ""
    if isinstance(targets, dict):
        return targets.get("id") or targets.get("displayName") or ""
    return ""


def _normalize_okta(rec: dict, prov) -> dict:
    actor = rec.get("actor") or {}
    client = rec.get("client") or {}
    outcome = rec.get("outcome") or {}
    return _identity_row(*prov, {
        "ts": rec.get("published"), "actor": actor.get("id") or actor.get("displayName") or actor.get("alternateId"),
        "action": rec.get("eventType"), "target": _first_target(rec),
        "ip": client.get("ipAddress"), "result": outcome.get("result"),
    }, rec, {"published", "eventType", "actor", "target", "client", "outcome"}, "okta")


def _workspace_event(rec: dict, prov) -> dict | None:
    events = rec.get("events")
    if not isinstance(events, list) or not events or not isinstance(events[0], dict):
        return None
    ev = events[0]
    actor = rec.get("actor") or {}
    resource = rec.get("resource") or {}
    ip = ""
    for param in ev.get("parameters") or []:
        if isinstance(param, dict) and param.get("name") == "ipAddress":
            ip = param.get("value") or ""
    return _identity_row(*prov, {
        "ts": rec.get("time"), "actor": actor.get("email") or actor.get("uniqueId"),
        "action": ev.get("type") or ev.get("name"),
        "target": resource.get("id") or resource.get("type") or "",
        "ip": ip or rec.get("ipAddress"), "result": ev.get("result") or rec.get("result"),
    }, rec, {"time", "actor", "events", "resource", "ipAddress", "result"}, "google_workspace")


def _normalize_entra_audit(rec: dict, prov) -> dict:
    initiated = rec.get("initiatedBy") or {}
    user = initiated.get("user") or {}
    app = initiated.get("app") or {}
    targets = rec.get("targetResources") or []
    target = ""
    if isinstance(targets, list) and targets and isinstance(targets[0], dict):
        target = (targets[0].get("userPrincipalName") or targets[0].get("id")
                  or targets[0].get("type") or "")
    return _identity_row(*prov, {
        "ts": rec.get("activityDateTime") or rec.get("time"),
        "actor": user.get("userPrincipalName") or user.get("id") or app.get("displayName") or app.get("appId"),
        "action": rec.get("activityDisplayName") or rec.get("operationName"),
        "target": target, "ip": rec.get("ipAddress") or initiated.get("ipAddress"),
        "result": rec.get("result"),
    }, rec, {"activityDateTime", "time", "activityDisplayName", "operationName",
             "initiatedBy", "targetResources", "ipAddress", "result"}, "entra")


def _identity_provider_from_record(rec) -> str | None:
    if not isinstance(rec, dict):
        return None
    if "eventType" in rec and "published" in rec and "actor" in rec:
        return "okta"
    if "initiatedBy" in rec and "operationName" in rec:
        return "entra"
    if "actor" in rec and "events" in rec and "time" in rec:
        return "google_workspace"
    return None


def _identity_provider_from_csv_header(header: str) -> str | None:
    low = header.lower()
    if "eventtype" in low and "published" in low and "actor" in low:
        return "okta"
    if "activitydisplayname" in low and "initiatedby" in low:
        return "entra"
    if "time" in low and "actor" in low and "events" in low:
        return "google_workspace"
    return None


def _identity_provider_from_text(text: str) -> str | None:
    if not text.strip():
        return None
    first = text.splitlines()[0] if text.splitlines() else ""
    if "," in first and not first.lstrip().startswith(("{", "[")):
        return _identity_provider_from_csv_header(first)
    if '"eventType"' in text and '"published"' in text and '"actor"' in text:
        return "okta"
    if '"initiatedBy"' in text and '"operationName"' in text:
        return "entra"
    if '"actor"' in text and '"events"' in text and '"time"' in text:
        return "google_workspace"
    return None


def identity_detect(source, first_record=None) -> str | None:
    """Return "identity_logs" when the head matches an identity shape, else None."""
    head: bytes = b""
    if isinstance(source, (bytes, bytearray)):
        head = _cloud_head_bytes(bytes(source))
    elif isinstance(source, (str, Path)):
        p = Path(source)
        head = _read_cloud_head(p) if p.is_file() else _cloud_head_bytes(str(source).encode("utf-8", errors="replace"))
    if head and _identity_provider_from_text(head.decode("utf-8", errors="replace")):
        return "identity_logs"
    if isinstance(first_record, dict) and _identity_provider_from_record(first_record):
        return "identity_logs"
    return None


def _parse_identity_json(text: str, prov) -> tuple[list[dict], bool]:
    records: list = []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        bad_line = False
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                bad_line = True
        if bad_line:
            _bad_line = True
        else:
            _bad_line = False
    else:
        _bad_line = False
        if isinstance(parsed, list):
            records = parsed
        elif isinstance(parsed, dict):
            records = [parsed]
        else:
            return [], True
    rows, bad = [], _bad_line
    for rec in records:
        provider = _identity_provider_from_record(rec)
        if provider == "okta":
            rows.append(_normalize_okta(rec, prov))
        elif provider == "entra":
            rows.append(_normalize_entra_audit(rec, prov))
        elif provider == "google_workspace":
            row = _workspace_event(rec, prov)
            if row is None:
                bad = True
            else:
                rows.append(row)
        else:
            bad = True
    return rows, bad or not records


def _parse_identity_csv(text: str, prov) -> tuple[list[dict], bool]:
    try:
        reader = csv.DictReader(text.splitlines())
        if not reader.fieldnames:
            return [], True
        provider = _identity_provider_from_csv_header(",".join(reader.fieldnames))
    except csv.Error:
        return [], True
    if provider is None:
        return [], True
    rows = []
    for raw in reader:
        if not raw or all(not v for v in raw.values() if v is not None):
            continue
        rec = {str(k): v for k, v in raw.items() if k}
        low = {k.lower(): v for k, v in rec.items()}
        if provider == "okta":
            rows.append(_identity_row(*prov, {
                "ts": low.get("published"), "actor": low.get("actor.id") or low.get("actor"),
                "action": low.get("eventtype"), "target": low.get("target.id") or low.get("target"),
                "ip": low.get("client.ipaddress"), "result": low.get("outcome.result"),
            }, rec, {"published", "eventType", "actor.id", "actor", "target.id", "target",
                     "client.ipAddress", "outcome.result"}, "okta"))
        elif provider == "entra":
            targets = low.get("targetresources") or ""
            try:
                parsed_targets = json.loads(targets)
                target = ""
                if isinstance(parsed_targets, list) and parsed_targets and isinstance(parsed_targets[0], dict):
                    target = parsed_targets[0].get("userPrincipalName") or parsed_targets[0].get("id") or ""
            except (json.JSONDecodeError, TypeError):
                target = targets
            rows.append(_identity_row(*prov, {
                "ts": low.get("activitydatetime"), "actor": low.get("initiatedby.user.userprincipalname")
                or low.get("initiatedby.app.displayname"),
                "action": low.get("activitydisplayname") or low.get("operationname"),
                "target": target, "ip": low.get("ipaddress"), "result": low.get("result"),
            }, rec, {"activityDateTime", "activityDisplayName", "operationName",
                     "initiatedBy.user.userPrincipalName", "initiatedBy.app.displayName",
                     "targetResources", "ipAddress", "result"}, "entra"))
        else:  # google_workspace
            rows.append(_identity_row(*prov, {
                "ts": low.get("time"), "actor": low.get("actor.email") or low.get("actor.uniqueid"),
                "action": low.get("events.type") or low.get("events.name"),
                "target": low.get("resource.id") or low.get("resource.type"),
                "ip": low.get("events.ipaddress") or low.get("ipaddress"),
                "result": low.get("events.result") or low.get("result"),
            }, rec, {"time", "actor.email", "actor.uniqueId", "events.type", "events.name",
                     "resource.id", "resource.type", "events.ipAddress", "ipAddress",
                     "events.result", "result"}, "google_workspace"))
    return rows, not rows


def _parse_identity_file(path: Path, collection: str) -> tuple[list[dict], list[str]]:
    try:
        text = _read_cloud_text(path)
    except OSError:
        return [], ["identity_unrecognized"]
    if not text.strip():
        return [], ["identity_unrecognized"]
    try:
        sha = sha256_file(path)
    except OSError:
        sha = ""
    prov = (collection, path.name, sha)
    first = text.splitlines()[0] if text.splitlines() else ""
    is_csv = "," in first and not first.lstrip().startswith(("{", "["))
    if is_csv or path.suffix.lower() == ".csv" or path.name.lower().endswith((".csv.gz", ".csv.gzip")):
        rows, bad = _parse_identity_csv(text, prov)
    else:
        rows, bad = _parse_identity_json(text, prov)
    if bad and not rows:
        return [], ["identity_unrecognized"]
    return rows, ["identity_malformed"] if bad else []


def parse_identity(source: Path, out_dir: Path | None = None, collection: str = "") -> tuple[list[dict], list[str]]:
    """Parse identity log(s) under `source` (file or tree) into identity_events.csv.

    Writes `<out_dir>/identity_events.csv` when out_dir is given (header always
    written). Unknown/malformed records flag instead of raising; secrets in
    detail are redacted and capped. Never runs Hayabusa/RECmd/EZ tools.
    """
    rows: list[dict] = []
    flags: list[str] = []
    files = [source] if source.is_file() else sorted(
        p for p in walk_all(source)
        if p.suffix.lower() in (".json", ".jsonl", ".csv", ".gz") and not p.name.lower().startswith("."))
    for p in files:
        try:
            r, f = _parse_identity_file(p, collection)
        except Exception as e:  # noqa: BLE001 — unknown format must not crash the mill
            logging.error("identity parse %s: %s", p, e)
            r, f = [], ["identity_unrecognized"]
        rows.extend(r)
        for flag in f:
            if flag not in flags:
                flags.append(flag)
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        with open(out_dir / "identity_events.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(IDENTITY_FIELDS))
            w.writeheader()
            w.writerows(rows)
    return rows, flags


# --- database (I8): SQLite schema-only + SQL dump CREATE TABLE names only ---
# Never executes SQL, never SELECTs row data. SQLite is opened read-only on
# a copy (with -wal/-shm) so uncheckpointed WAL rows survive; only
# sqlite_master, PRAGMA table_info and COUNT(*) are queried (allowlist).
DATABASE_FIELDS = ("collection", "source_file", "sha256", "format", "table_name",
                   "columns", "column_count", "row_count", "flags")
SQLITE_HEADER = b"SQLite format 3\x00"
_CREATE_TABLE_RE = re.compile(
    r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"
    r"(?:\"([^\"]+)\"|`([^`]+)`|\[([^\]]+)\]|([\w$]+))"
    r"(?:\s*\.\s*(?:\"([^\"]+)\"|`([^`]+)`|\[([^\]]+)\]|([\w$]+)))?",
    re.I)
_BROWSER_DB_BASENAMES = {"history", "history.db", "cookies", "cookies.sqlite",
                         "places.sqlite", "web data", "login data", "key4.db"}


def _database_row(collection, source_file, sha256, fmt, table, columns="",
                  column_count="", row_count="", flags=()):
    return {"collection": collection, "source_file": source_file, "sha256": sha256,
            "format": fmt, "table_name": table, "columns": columns,
            "column_count": column_count, "row_count": row_count,
            "flags": ";".join(flags)}


def _sqlite_schema_rows(db_path: Path, collection: str, sha256: str):
    """Schema-only rows for one SQLite file; ([], flags) on unreadable/encrypted."""
    if probe_header(db_path, len(SQLITE_HEADER)) != SQLITE_HEADER:
        return [], ["encrypted_database"]
    import tempfile
    try:
        with tempfile.TemporaryDirectory(prefix="cgl-db-") as tmp:
            copied = copy_sqlite_trio(db_path, Path(tmp))
            conn = sqlite3.connect(sqlite_ro_uri(copied), uri=True)
            try:
                conn.execute("PRAGMA query_only = ON")
                tables = [r[0] for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' "
                    "AND name NOT LIKE 'sqlite_%' ORDER BY name")]
                rows = []
                for table in tables:
                    cols = [r[1] for r in conn.execute(
                        f"PRAGMA table_info({_quote_ident(table)})")]
                    try:
                        count = conn.execute(
                            f"SELECT COUNT(*) FROM {_quote_ident(table)}").fetchone()[0]
                    except sqlite3.Error:
                        count = ""
                    rows.append(_database_row(collection, db_path.name, sha256, "sqlite",
                                              table, ";".join(cols), len(cols), count))
                return rows, []
            finally:
                conn.close()
    except (sqlite3.Error, OSError) as e:
        logging.error("database sqlite %s: %s", db_path, e)
        return [], ["database_unreadable"]


def _sql_dump_rows(path: Path, collection: str, sha256: str):
    """Stream a .sql dump, naming CREATE TABLEs only. Never executes it."""
    fmt, tables, flags = "sql_dump", [], []
    try:
        with open(path, "rb") as fh:
            # Buffered line iteration streams huge dumps without loading them.
            for raw in fh:
                line = raw.decode("utf-8", errors="replace")
                stripped = line.lstrip()
                if fmt == "sql_dump":
                    if stripped.startswith("-- MySQL dump"):
                        fmt = "mysql"
                    elif stripped.startswith("-- PostgreSQL database dump"):
                        fmt = "postgres"
                for m in _CREATE_TABLE_RE.finditer(line):
                    # Last non-empty group is the table name (schema-qualified
                    # forms put it in the second group set).
                    name = next((g for g in reversed(m.groups()) if g), "")
                    if name and name not in tables:
                        tables.append(name)
    except OSError as e:
        logging.error("database dump %s: %s", path, e)
        return [], ["database_unreadable"]
    if not tables:
        flags.append("dump_unparsed")
    return ([_database_row(collection, path.name, sha256, fmt, t, flags=flags)
             for t in tables], flags)


def parse_database(source: Path, out_dir: Path | None = None,
                   collection: str = "") -> tuple[list[dict], list[str], bool]:
    """Schema inventory for SQLite files / CREATE TABLE names for .sql dumps.

    Writes <out_dir>/database_tables.csv when out_dir is given. Returns
    (rows, flags, sql_only) — sql_only is True when every parsed file was a
    .sql dump, so callers queue the stage instead of reporting ok.
    """
    rows, flags, saw_sqlite, saw_sql = [], [], False, False
    files = [source] if source.is_file() else sorted(walk_all(source), key=lambda q: q.as_posix())
    for p in files:
        if p.name.lower().endswith(("-wal", "-shm")):
            continue
        if p.suffix.lower() == ".sql":
            saw_sql = True
            try:
                digest = sha256_file(p)
                r, f = _sql_dump_rows(p, collection, digest)
            except Exception as e:  # noqa: BLE001 — one bad dump must not crash the mill
                logging.error("database dump %s: %s", p, e)
                r, f = [], ["database_unreadable"]
            rows.extend(r)
            for flag in f:
                if flag not in flags:
                    flags.append(flag)
        elif p.suffix.lower() in (".db", ".sqlite", ".db3") or probe_header(p, len(SQLITE_HEADER)) == SQLITE_HEADER:
            if p.name.lower() in _BROWSER_DB_BASENAMES or p.name.lower() == "manifest.db" \
                    or synology_label(p.name) is not None:
                continue  # browser / iOS / Synology own these SQLite files
            saw_sqlite = True
            try:
                digest = sha256_file(p)
                r, f = _sqlite_schema_rows(p, collection, digest)
            except Exception as e:  # noqa: BLE001
                logging.error("database sqlite %s: %s", p, e)
                r, f = [], ["database_unreadable"]
            rows.extend(r)
            for flag in f:
                if flag not in flags:
                    flags.append(flag)
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)
        with open(out_dir / "database_tables.csv", "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=list(DATABASE_FIELDS))
            w.writeheader()
            w.writerows(rows)
    return rows, flags, bool(saw_sql and not saw_sqlite)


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
    # Browser SQLite (History/Cookies/places.sqlite/History.db): header +
    # basename only. Login Data / Web Data / key4.db stay unconfirmed here.
    # Android backup: header magic, or extension-only (probe_required).
    # iOS Manifest.db is claimed by the Manifest.db+Info.plist path pair
    # in classify_with_flags, never by a lone SQLite header.
    if head.startswith(b"ANDROID BACKUP\n"):
        return "mobile_backup", ["encrypted_backup"] if b"AES-256" in head else []
    if suffix == ".ab":
        return "mobile_backup", ["probe_required"]
    if head.startswith(b"SQLite format 3\x00") and Path(path).name.lower() in BROWSER_BASENAMES:
        return "browser_artifacts", ["probe_required"]
    # network_pcap: magic first (all 4 pcap magics + pcapng SHB, any
    # extension), extension-only .pcap/.pcapng flagged. Hash in place;
    # the Windows mill never extracts or dissects captures.
    if head.startswith(b"\x0a\x0d\x0d\x0a") and head[8:12] == b"\x1a\x2b\x3c\x4d":
        return "network_pcap", []
    if head.startswith((b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4",
                        b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")):
        return "network_pcap", []
    if suffix in (".pcap", ".pcapng"):
        return "network_pcap", ["pcap_probe_required"]
    return None, []


# --- container_image (I7): tar listing + small-JSON inventory only ----------
# Never extract layers, never docker-load, never run an image. Layer bytes
# are never read; only manifest/index/config JSON (<= 1 MiB) is parsed
# in memory. The Windows mill hashes the tar in place and queues the
# container_inventory stage; the Linux worker re-runs this inventory.
CONTAINER_TAR_SUFFIXES = (".tar", ".tar.gz", ".tar.bz2", ".tar.xz", ".tgz")
CONTAINER_INVENTORY_HEADERS = [
    "collection", "source_file", "sha256", "layout", "repo_tag", "digest",
    "media_type", "platform_os", "platform_arch", "config_digest",
    "layer_digest", "layer_media_type", "layer_size", "created_utc",
    "labels", "flags",
]
_MAX_CONTAINER_JSON = 1_048_576


def _norm_member(name: str) -> str:
    return name.replace("\\", "/").lstrip("./").lower()


def _parse_json_bytes(data: bytes):
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return None


def _container_manifests_from_getters(get_json, size_of, names):
    """Build manifest dicts from get_json(name)/size_of(name) accessors.

    Returns (manifests, flags); each manifest: layout, repo_tag, digest,
    media_type, platform_os/arch, config_digest, layers, config (dict|None).
    """
    flags: list[str] = []
    manifests = []
    name_set = {_norm_member(n) for n in names}
    if "manifest.json" in name_set:
        doc = get_json("manifest.json")
        entries = doc if isinstance(doc, list) else [doc] if isinstance(doc, dict) else []
        for entry in entries:
            if not isinstance(entry, dict) or "Config" not in entry or "RepoTags" not in entry:
                continue
            layers = []
            for layer_name in entry.get("Layers") or []:
                if not isinstance(layer_name, str):
                    continue
                stem = layer_name.replace("\\", "/").rstrip("/").split("/")[-2] \
                    if layer_name.replace("\\", "/").rstrip("/").count("/") >= 1 else ""
                digest = stem if re.fullmatch(r"[0-9a-f]{32,}", stem or "") else ""
                layers.append({"digest": digest, "media_type": "",
                               "size": size_of(layer_name)})
            config = get_json(entry.get("Config")) if isinstance(entry.get("Config"), str) else None
            manifests.append({
                "layout": "docker", "repo_tag": (entry.get("RepoTags") or [""])[0] or "",
                "digest": "", "media_type": "", "platform_os": "", "platform_arch": "",
                "config_digest": "", "layers": layers,
                "config": config if isinstance(config, dict) else None,
            })
        if manifests:
            return manifests, flags
    if "index.json" in name_set and "oci-layout" in name_set:
        index = get_json("index.json")
        if isinstance(index, dict) and isinstance(index.get("manifests"), list):
            for ref in index["manifests"]:
                if not isinstance(ref, dict):
                    continue
                digest = ref.get("digest") or ""
                platform = ref.get("platform") or {}
                blob = f"blobs/sha256/{digest.split(':', 1)[-1]}" if ":" in digest else ""
                doc = get_json(blob) if blob else None
                layers, config_digest, config = [], "", None
                if isinstance(doc, dict):
                    config_digest = (doc.get("config") or {}).get("digest") or ""
                    layers = [{"digest": (l.get("digest") or ""),
                               "media_type": l.get("mediaType") or "",
                               "size": l.get("size") or ""}
                              for l in doc.get("layers") or [] if isinstance(l, dict)]
                    if config_digest and ":" in config_digest:
                        cfg = get_json(f"blobs/sha256/{config_digest.split(':', 1)[-1]}")
                        config = cfg if isinstance(cfg, dict) else None
                else:
                    flags.append("missing_manifest_blob")
                manifests.append({
                    "layout": "oci", "repo_tag": "", "digest": digest,
                    "media_type": ref.get("mediaType") or "",
                    "platform_os": platform.get("os") or "",
                    "platform_arch": platform.get("architecture") or "",
                    "config_digest": config_digest, "layers": layers,
                    "config": config,
                })
            if manifests:
                return manifests, flags
    return [], flags


def _container_rows(collection, source_file, sha256, manifests, base_flags):
    rows, seen_layers = [], set()
    for m in manifests:
        config = m.get("config") or {}
        labels = (config.get("config") or {}).get("Labels") or (config.get("config") or {}).get("labels") or {}
        label_text = ""
        if isinstance(labels, dict) and labels:
            label_text = json.dumps(labels, sort_keys=True)[:2048]
        created = config.get("created") or ""
        layers = m.get("layers") or []
        if not layers:
            rows.append({
                "collection": collection, "source_file": source_file,
                         "sha256": sha256, "layout": m["layout"],
                         "repo_tag": m["repo_tag"], "digest": m["digest"],
                         "media_type": m["media_type"],
                         "platform_os": m["platform_os"],
                         "platform_arch": m["platform_arch"],
                         "config_digest": m["config_digest"],
                         "layer_digest": "", "layer_media_type": "", "layer_size": "",
                         "created_utc": created, "labels": label_text,
                         "flags": ";".join(base_flags)})
            continue
        for layer in layers:
            layer_flags = list(base_flags)
            key = (m["repo_tag"], m["digest"], layer.get("digest") or "")
            if layer.get("digest") and key in seen_layers:
                layer_flags.append("duplicate_layer")
            if layer.get("digest"):
                seen_layers.add(key)
            if not layer.get("digest"):
                layer_flags.append("missing_layer_digest")
            rows.append({
                "collection": collection, "source_file": source_file,
                "sha256": sha256, "layout": m["layout"], "repo_tag": m["repo_tag"],
                "digest": m["digest"], "media_type": m["media_type"],
                "platform_os": m["platform_os"], "platform_arch": m["platform_arch"],
                "config_digest": m["config_digest"],
                "layer_digest": layer.get("digest") or "",
                "layer_media_type": layer.get("media_type") or "",
                "layer_size": layer.get("size") or "",
                "created_utc": created, "labels": label_text,
                "flags": ";".join(layer_flags),
            })
    return rows


def probe_container_tar(path: Path):
    """List-only tar probe: manifest.json+config/layer blobs, or OCI layout."""
    try:
        with tarfile.open(path, "r:*") as tar:
            members = [m for m in tar.getmembers() if m.isfile()]
    except (tarfile.TarError, OSError, EOFError, ValueError):
        return None
    names = {_norm_member(m.name) for m in members}
    has_layers = any(n.endswith((".tar", ".tar.gz")) or n.startswith("blobs/")
                     for n in names)
    if not has_layers:
        return None
    if "manifest.json" in names or ("index.json" in names and "oci-layout" in names):
        return "container_image", []
    return None


def container_inventory(source: Path, collection: str,
                        sha256: str | None) -> tuple[list[dict], list[str]]:
    """Inventory a container tar (list-only) or an extracted tree, in place."""
    if source.is_file():
        try:
            tar = tarfile.open(source, "r:*")
        except (tarfile.TarError, OSError, EOFError, ValueError):
            return [], ["container_tar_unreadable"]
        with tar:
            try:
                members = [m for m in tar.getmembers() if m.isfile()]
            except (tarfile.TarError, OSError, EOFError, ValueError):
                return [], ["container_tar_unreadable"]
            by_name = {_norm_member(m.name): m for m in members}

            def get_json(name):
                if not isinstance(name, str):
                    return None
                member = by_name.get(_norm_member(name))
                if member is None or member.size > _MAX_CONTAINER_JSON:
                    return None
                try:
                    f = tar.extractfile(member)
                    if f is None:
                        return None
                    with f:
                        return _parse_json_bytes(f.read(_MAX_CONTAINER_JSON + 1))
                except (tarfile.TarError, OSError, EOFError, ValueError):
                    return None

            def size_of(name):
                member = by_name.get(_norm_member(name)) if isinstance(name, str) else None
                return member.size if member is not None else ""
            manifests, flags = _container_manifests_from_getters(
                get_json, size_of, list(by_name))
        return _container_rows(collection, source.name, sha256 or "", manifests, flags), flags
    # Extracted tree: read manifest/index/config in place, stat layer sizes.
    files = sorted(walk_all(source), key=lambda p: p.as_posix()) if source.is_dir() else []
    rel = {p.relative_to(source).as_posix().lower(): p for p in files}

    def get_json(name):
        if not isinstance(name, str):
            return None
        p = rel.get(_norm_member(name))
        if p is None or p.stat().st_size > _MAX_CONTAINER_JSON:
            return None
        try:
            return _parse_json_bytes(p.read_bytes())
        except OSError:
            return None

    def size_of(name):
        p = rel.get(_norm_member(name)) if isinstance(name, str) else None
        try:
            return p.stat().st_size if p is not None else ""
        except OSError:
            return ""
    manifests, flags = _container_manifests_from_getters(get_json, size_of, list(rel))
    return _container_rows(collection, source.name, sha256 or "", manifests, flags), flags


def write_container_inventory(path: Path, rows: list[dict]) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=CONTAINER_INVENTORY_HEADERS)
        w.writeheader()
        for row in rows:
            w.writerow({k: row.get(k, "") for k in CONTAINER_INVENTORY_HEADERS})


LOOSE_SUFFIXES = frozenset({
    ".e01", ".ex01", ".aff", ".aff4", ".vhd", ".vhdx", ".vmdk", ".qcow2",
    ".vdi", ".dmg", ".raw", ".dd", ".img", ".mem", ".dmp", ".lime", ".vmem",
    ".vrz", ".json", ".jsonl", ".json.gz", ".csv", ".gz", ".tar", ".tgz",
    ".db", ".sqlite", ".db3", ".sql", ".mbox", ".eml", ".pst", ".ost",
    ".edb", ".msg", ".pcap", ".pcapng", ".ab",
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
    if suffixes in CONTAINER_TAR_SUFFIXES:
        hit = probe_container_tar(path)
        if hit:
            return hit
    if suffixes in (".db", ".sqlite", ".db3"):
        if path.name.lower() in BROWSER_BASENAMES:
            if probe_header(path, len(SQLITE_HEADER)) == SQLITE_HEADER:
                return "browser_artifacts", ["probe_required"]
            return None, []
        if path.name.lower() in _BROWSER_DB_BASENAMES or path.name.lower() == "manifest.db" \
                or synology_label(path.name) is not None:
            return None, []
        hit = _detect_new_magic(probe_header(path), path.name.lower(), suffixes)
        if hit:
            return hit
        return "database", ["encrypted_database"]  # header mismatch: never decrypt
    if suffixes in (".mbox", ".eml", ".pst", ".ost", ".edb", ".msg"):
        # Email mailbox: binary magic beats extension; .mbox/.eml by shape;
        # extension-only binary formats are probe_required (queued, not parsed).
        hit = _detect_new_magic(probe_header(path), path.name.lower(), suffixes)
        if hit and hit[0] == "email_mailbox":
            return hit
        if suffixes in EMAIL_BINARY_SUFFIXES:
            return "email_mailbox", ["probe_required"]
        text = probe_header(path).decode("utf-8", errors="replace")
        first = text.split("\n", 1)[0] if text else ""
        if first.startswith("From ") or (first.startswith("From:") and "Subject:" in text):
            return "email_mailbox", []
    if suffixes == ".sql":
        head = probe_header(path).decode("utf-8", errors="replace")
        if _detect_new_shape(head) == "database":
            return "database", []
        return "database", ["probe_required"]
    # I2: loose flow/zeek files (text/CSV/JSON shapes, binary flow magic).
    _net_head = probe_header(path, 8192)
    _net_hit = _detect_new_magic(_net_head, path.name.lower(), path.suffix.lower())
    if _net_hit and _net_hit[0] in ("network_flow", "zeek", "network_pcap"):
        return _net_hit
    if path.suffix.lower() in (".ipfix", ".nfcapd"):
        return "network_flow", ["probe_required"]
    try:
        _net_shape = _detect_new_shape(_net_head.decode("utf-8", errors="replace"))
    except OSError:
        _net_shape = None
    if _net_shape in ("network_flow", "zeek"):
        return _net_shape, []
    if path.suffix.lower() == ".csv":
        _first = _net_head.decode("utf-8", errors="replace").splitlines()[:1]
        if _first and any(a in _first[0].lower() for a in ("srcaddr", "src_ip", "source_ip", "orig_h")):
            return "network_flow", []
    if suffixes in (".json", ".jsonl", ".json.gz", ".csv", ".csv.gz"):
        try:
            if suffixes.endswith(".gz"):
                import gzip
                with gzip.open(path, "rb") as f:
                    head = f.read(8192).decode("utf-8", errors="replace")
            else:
                head = probe_header(path).decode("utf-8", errors="replace")
        except (OSError, EOFError, ValueError):
            return None, []
        if _identity_provider_from_text(head):
            return "identity_logs", []
        kind = _detect_from_text(head)
        if kind:
            return kind, []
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


# R2 evidence-expansion detection stubs (docs/evidence-expansion-spec.md).
# Magic first, shape second; parsers are queued, not implemented here.
def _detect_new_magic(head: bytes, basename: str, suffix: str):
    if head.startswith(b"\x0a\x0d\x0d\x0a") and head[8:12] == b"\x1a\x2b\x3c\x4d":
        return "network_pcap", []
    if head.startswith((b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")):
        return "network_pcap", []
    if head.startswith((b"\x21\x22SD\x42\x43\x00\x00", b"\x21\x22SD\x42\x43\x00\x01")):
        return "email_mailbox", []
    if head.startswith(b"\xf3\x26\x89\x4e") or head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "email_mailbox", []
    if head.startswith(b"SQLite format 3\x00"):
        if basename in BROWSER_BASENAMES:
            return "browser_artifacts", ["probe_required"]
        if basename == "manifest.db" or synology_label(basename) is not None:
            return None
        return "database", ["probe_required"]
    if head.startswith(b"ANDROID BACKUP\n"):
        return "mobile_backup", ["encrypted_backup"] if b"AES-256" in head else []
    if suffix == ".ipfix" and head.startswith(b"\x00\x0a"):
        return "network_flow", []
    if suffix == ".nfcapd" and head.startswith((b"\x00\x05", b"\x00\x09")):
        return "network_flow", []
    return None


def _detect_new_shape(text: str):
    lines = text.split("\n")
    first = lines[0] if lines else ""
    if "," in first and not first.lstrip().startswith(("{", "[")):
        if _identity_provider_from_csv_header(first):
            return "identity_logs"
    if "#separator" in text and "#fields" in text:
        return "zeek"
    if '"x-zeek"' in text:
        return "zeek"
    if re.match(r"^[2345] \S+ \S+ \S+ \S+ \d+ \d+ \d+ \d+ \d+ \d+ \d+ (ACCEPT|REJECT|OK|NODATA)", first):
        return "network_flow"
    if first.startswith("From:") and "Subject:" in text:
        return "email_mailbox"
    if first.startswith("From "):
        return "email_mailbox"
    if '"eventType"' in text and '"published"' in text and '"actor"' in text:
        return "identity_logs"
    if '"actor"' in text and '"events"' in text and '"time"' in text:
        return "identity_logs"
    if '"initiatedBy"' in text and '"operationName"' in text:
        return "identity_logs"
    if first.startswith("-- MySQL dump") or first.startswith("-- PostgreSQL database dump"):
        return "database"
    first_non_empty = next((l for l in lines if l.strip()), "")
    if first_non_empty.startswith("CREATE TABLE"):
        return "database"
    return None


def _detect_new_paths(paths, tree_text):
    bases = [p.rsplit("/", 1)[-1] for p in paths]
    if "manifest.db" in bases and "info.plist" in bases:
        plist = next((t for p, t in tree_text.items() if p.rsplit("/", 1)[-1] == "manifest.plist"), "")
        return "mobile_backup", ["encrypted_backup"] if "IsEncrypted" in plist and "<true/>" in plist else []
    if "oci-layout" in bases and "index.json" in bases:
        return "container_image", []
    manifest = next((t for p, t in tree_text.items() if p.replace("\\", "/").lower() == "manifest.json"), "")
    if '"Config"' in manifest and '"RepoTags"' in manifest:
        return "container_image", []
    return None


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
    # R2 magic phase (velo guard: a Velociraptor tree is never reclassified).
    _has_velo = any("/results/" in p and p.endswith(".json") for p in paths) or any(p.endswith("collection.json") for p in paths)
    if not _has_velo:
        for p in sorted(walk_all(extract), key=lambda q: q.as_posix()):
            head = probe_header(p, 8192)
            hit = _detect_new_magic(head, p.name.lower(), p.suffix.lower())
            if hit:
                return hit
            suffix = p.suffix.lower()
            if suffix in (".pcap", ".pcapng"):
                return "network_pcap", ["pcap_probe_required"]
            if suffix == ".ab":
                return "mobile_backup", ["probe_required"]
            if suffix in (".pst", ".ost", ".msg", ".edb"):
                return "email_mailbox", ["probe_required"]
            if suffix in (".ipfix", ".nfcapd"):
                return "network_flow", ["probe_required"]
            if suffix == ".sql" and _detect_new_shape(head.decode("utf-8", errors="replace")) != "database":
                return "database", ["probe_required"]
            if suffix in (".db", ".sqlite", ".db3") and not head.startswith(SQLITE_HEADER) \
                    and p.name.lower() not in _BROWSER_DB_BASENAMES and p.name.lower() != "manifest.db" \
                    and synology_label(p.name) is None:
                return "database", ["encrypted_database"]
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
    # R2 evidence-expansion: path pairs, then shape markers (identity
    # before cloud shapes so initiatedBy wins over cloud_azure).
    _tree_text = {p.relative_to(extract).as_posix().lower(): probe_header(p, 8192).decode("utf-8", errors="replace") for p in walk_all(extract)}
    _rel_paths = [p.relative_to(extract).as_posix().lower() for p in walk_all(extract)]
    _new_hit = _detect_new_paths(_rel_paths, _tree_text)
    if _new_hit:
        return _new_hit
    for _text in _tree_text.values():
        _hit = _detect_new_shape(_text)
        if _hit:
            return _hit, []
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


# --- browser_artifacts (I4): standalone browser SQLite, stdlib only --------
# History/Cookies/Downloads only, and only outside velo_windows trees (the
# classify guard). Every DB is copied with its -wal/-shm sidecars before
# opening, opened read-only, and queried with allowlisted tables/columns
# only. Cookie values are never emitted: only a SHA-256 of the value.
# Login Data / Web Data / key4.db are never opened by this stage.

BROWSER_HISTORY_HEADERS = ["collection", "source_file", "sha256", "browser", "url",
                           "title", "visit_count", "last_visit_utc", "visit_utc",
                           "transition", "flags"]
BROWSER_DOWNLOADS_HEADERS = ["collection", "source_file", "sha256", "browser", "url",
                             "target_path", "start_utc", "end_utc", "total_bytes",
                             "state", "flags"]
BROWSER_COOKIES_HEADERS = ["collection", "source_file", "sha256", "browser", "host",
                           "name", "path", "expires_utc", "secure", "http_only",
                           "created_utc", "last_access_utc", "value_sha256", "flags"]


def _browser_name(path: Path) -> str:
    parts = path.as_posix().lower().split("/")
    if "edge" in parts or any("microsoft-edge" in p for p in parts):
        return "edge"
    if "firefox" in parts:
        return "firefox"
    if "safari" in parts:
        return "safari"
    if any(p in ("chrome", "chromium", "google-chrome") for p in parts):
        return "chrome"
    base = path.name.lower()
    if base in ("places.sqlite", "cookies.sqlite"):
        return "firefox"
    if base == "history.db":
        return "safari"
    return "chrome"


def _fmt_dt(dt) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _webkit_us(v) -> str:
    try:
        if v is None or v == "":
            return ""
        return _fmt_dt(datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=int(v)))
    except (OverflowError, ValueError, TypeError):
        return ""


def _prtime_us(v) -> str:
    try:
        if v is None or v == "":
            return ""
        return _fmt_dt(datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=int(v)))
    except (OverflowError, ValueError, TypeError):
        return ""


def _unix_s(v) -> str:
    try:
        if v is None or v == "":
            return ""
        return _fmt_dt(datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=float(v)))
    except (OverflowError, ValueError, TypeError):
        return ""


def _safari_s(v) -> str:
    try:
        if v is None or v == "":
            return ""
        return _fmt_dt(datetime(2001, 1, 1, tzinfo=timezone.utc) + timedelta(seconds=float(v)))
    except (OverflowError, ValueError, TypeError):
        return ""


def _bool01(v) -> str:
    return "" if v is None else ("1" if v else "0")


def _table_cols(conn, table: str) -> list[str] | None:
    rows = conn.execute(f"PRAGMA table_info({_quote_ident(table)})").fetchall()
    return [r[1] for r in rows] if rows else None


def _select(conn, table: str, cols: list[str], where: str = "") -> list[dict]:
    """Rows as dicts, selecting only `cols` that exist in `table`."""
    real = _table_cols(conn, table) or []
    use = [c for c in cols if c in real]
    if not use:
        return []
    sql = f"SELECT {', '.join(_quote_ident(c) for c in use)} FROM {_quote_ident(table)}"
    if where:
        sql += f" WHERE {where}"
    return [dict(zip(use, r)) for r in conn.execute(sql)]


def _parse_browser_db(db_path: Path, dest: Path, collection: str):
    """Parse one browser DB (copy-first, read-only). Returns
    (history_rows, download_rows, cookie_rows, flags) as CSV-ready lists."""
    flags: list[str] = []
    if not probe_header(db_path, 16).startswith(b"SQLite format 3\x00"):
        return [], [], [], ["browser_sqlite_unreadable"]
    browser = _browser_name(db_path)
    base = db_path.name.lower()
    dialect = "firefox" if base in ("places.sqlite", "cookies.sqlite") else (
        "safari" if base == "history.db" else "chromium")
    digest = sha256_file(db_path)
    source_file = db_path.as_posix()
    if (db_path.with_name(db_path.name + "-wal")).is_file():
        flags.append("wal_sidecar_copied")
    tmp = dest / "_browser_copy" / f"{hashlib.sha256(str(db_path.resolve()).encode()).hexdigest()[:12]}_{db_path.name}"
    tmp.mkdir(parents=True, exist_ok=True)
    copied = copy_sqlite_trio(db_path, tmp)
    conn = None
    try:
        conn = sqlite3.connect(sqlite_ro_uri(copied), uri=True, timeout=5)
        conn.execute("PRAGMA query_only = ON")
        hist, dl, ck = [], [], []
        if dialect == "chromium":
            hist, dl, ck = _browser_chromium(conn, browser, source_file, digest, flags)
        elif dialect == "firefox":
            hist, dl, ck = _browser_firefox(conn, browser, source_file, digest, flags)
        else:
            hist, dl, ck = _browser_safari(conn, browser, source_file, digest, flags)
        return hist, dl, ck, flags
    except sqlite3.Error as e:
        flags.append("browser_sqlite_locked" if "locked" in str(e).lower() else "browser_sqlite_unreadable")
        return [], [], [], flags
    except Exception as e:  # corrupt header / I/O: flag, never crash the mill
        logging.error("browser sqlite %s: %s", db_path, e)
        flags.append("browser_sqlite_unreadable")
        return [], [], [], flags
    finally:
        if conn is not None:
            conn.close()


def _browser_chromium(conn, browser, source_file, digest, flags):
    hist, dl, ck = [], [], []
    cols = _table_cols(conn, "urls")
    if cols is None:
        flags.append("missing_table:urls")
    else:
        if "url" not in cols:
            flags.append("schema_drift:urls")
        else:
            urls = _select(conn, "urls", ["id", "url", "title", "visit_count", "last_visit_time"])
            by_id = {r.get("id"): r for r in urls if r.get("id") is not None}
            vcols = _table_cols(conn, "visits")
            if vcols is None:
                flags.append("missing_table:visits")
                for r in urls:
                    hist.append([browser, source_file, digest, r.get("url", ""), r.get("title", ""),
                                 r.get("visit_count", ""), _webkit_us(r.get("last_visit_time")),
                                 _webkit_us(r.get("last_visit_time")), "", ""])
            elif "visit_time" not in vcols or "place_id" not in vcols:
                flags.append("schema_drift:visits")
                for r in urls:
                    hist.append([browser, source_file, digest, r.get("url", ""), r.get("title", ""),
                                 r.get("visit_count", ""), _webkit_us(r.get("last_visit_time")),
                                 _webkit_us(r.get("last_visit_time")), "", ""])
            else:
                for v in _select(conn, "visits", ["place_id", "visit_time", "transition"]):
                    u = by_id.get(v.get("place_id"))
                    if not u:
                        continue
                    hist.append([browser, source_file, digest, u.get("url", ""), u.get("title", ""),
                                 u.get("visit_count", ""), _webkit_us(u.get("last_visit_time")),
                                 _webkit_us(v.get("visit_time")), v.get("transition", ""), ""])
    dcols = _table_cols(conn, "downloads")
    if dcols is None:
        flags.append("missing_table:downloads")
    elif "id" not in dcols:
        flags.append("schema_drift:downloads")
    else:
        chains: dict = {}
        if _table_cols(conn, "downloads_url_chains") is not None:
            for c in _select(conn, "downloads_url_chains", ["id", "chain_id", "url"]):
                if c.get("chain_id") is not None and c.get("chain_id") not in chains:
                    chains[c["chain_id"]] = c.get("url", "")
        for r in _select(conn, "downloads", ["id", "tab_url", "current_path", "target_path",
                                             "total_bytes", "state", "start_time", "end_time"]):
            dl.append([browser, source_file, digest, chains.get(r.get("id"), r.get("tab_url", "")),
                       r.get("current_path") or r.get("target_path") or "",
                       _webkit_us(r.get("start_time")), _webkit_us(r.get("end_time")),
                       r.get("total_bytes", ""), r.get("state", ""), ""])
    ccols = _table_cols(conn, "cookies")
    if ccols is None:
        flags.append("missing_table:cookies")
    elif "host_key" not in ccols or "name" not in ccols:
        flags.append("schema_drift:cookies")
    else:
        if "value" not in ccols:
            flags.append("schema_drift:cookies")
        for r in _select(conn, "cookies", ["host_key", "name", "path", "expires_utc", "is_secure",
                                           "is_httponly", "creation_utc", "last_access_time", "value"]):
            # encrypted_value is never selected; plaintext value is hashed only.
            v = r.get("value")
            ck.append([browser, source_file, digest, r.get("host_key", ""), r.get("name", ""),
                       r.get("path", ""), _webkit_us(r.get("expires_utc")), _bool01(r.get("is_secure")),
                       _bool01(r.get("is_httponly")), _webkit_us(r.get("creation_utc")),
                       _webkit_us(r.get("last_access_time")),
                       hashlib.sha256(str(v).encode()).hexdigest() if v else "",
                       "value_redacted" if v else ""])
    return hist, dl, ck


def _browser_firefox(conn, browser, source_file, digest, flags):
    hist, dl, ck = [], [], []
    cols = _table_cols(conn, "moz_places")
    if cols is None:
        flags.append("missing_table:moz_places")
    elif "url" not in cols:
        flags.append("schema_drift:moz_places")
    else:
        where = "hidden = 0" if "hidden" in cols else ""
        places = _select(conn, "moz_places", ["id", "url", "title", "visit_count", "last_visit_date"], where)
        by_id = {r.get("id"): r for r in places if r.get("id") is not None}
        vcols = _table_cols(conn, "moz_historyvisits")
        if vcols is None:
            flags.append("missing_table:moz_historyvisits")
            for r in places:
                hist.append([browser, source_file, digest, r.get("url", ""), r.get("title", ""),
                             r.get("visit_count", ""), _prtime_us(r.get("last_visit_date")),
                             _prtime_us(r.get("last_visit_date")), "", ""])
        elif "visit_date" not in vcols or "place_id" not in vcols:
            flags.append("schema_drift:moz_historyvisits")
            for r in places:
                hist.append([browser, source_file, digest, r.get("url", ""), r.get("title", ""),
                             r.get("visit_count", ""), _prtime_us(r.get("last_visit_date")),
                             _prtime_us(r.get("last_visit_date")), "", ""])
        else:
            for v in _select(conn, "moz_historyvisits", ["place_id", "visit_date", "visit_type"]):
                u = by_id.get(v.get("place_id"))
                if not u:
                    continue
                hist.append([browser, source_file, digest, u.get("url", ""), u.get("title", ""),
                             u.get("visit_count", ""), _prtime_us(u.get("last_visit_date")),
                             _prtime_us(v.get("visit_date")), v.get("visit_type", ""), ""])
    ccols = _table_cols(conn, "moz_cookies")
    if ccols is None:
        flags.append("missing_table:moz_cookies")
    elif "host" not in ccols or "name" not in ccols:
        flags.append("schema_drift:moz_cookies")
    else:
        if "value" not in ccols:
            flags.append("schema_drift:moz_cookies")
        for r in _select(conn, "moz_cookies", ["host", "name", "path", "expiry", "isSecure",
                                               "isHttpOnly", "creationTime", "lastAccessed", "value"]):
            v = r.get("value")
            ck.append([browser, source_file, digest, r.get("host", ""), r.get("name", ""),
                       r.get("path", ""), _unix_s(r.get("expiry")), _bool01(r.get("isSecure")),
                       _bool01(r.get("isHttpOnly")), _prtime_us(r.get("creationTime")),
                       _prtime_us(r.get("lastAccessed")),
                       hashlib.sha256(str(v).encode()).hexdigest() if v else "",
                       "value_redacted" if v else ""])
    return hist, dl, ck


def _browser_safari(conn, browser, source_file, digest, flags):
    hist, dl, ck = [], [], []
    vcols = _table_cols(conn, "history_visits")
    if vcols is None:
        flags.append("missing_table:history_visits")
        icols = _table_cols(conn, "history_items")
        if icols is None:
            flags.append("missing_table:history_items")
        elif "url" not in icols:
            flags.append("schema_drift:history_items")
        else:
            for r in _select(conn, "history_items", ["url", "title"]):
                hist.append([browser, source_file, digest, r.get("url", ""), r.get("title", ""),
                             "", "", "", "", ""])
    elif "url" not in vcols or "visit_time" not in vcols:
        flags.append("schema_drift:history_visits")
    else:
        titles = {}
        if _table_cols(conn, "history_items") is not None:
            for r in _select(conn, "history_items", ["id", "title"]):
                if r.get("id") is not None:
                    titles[r["id"]] = r.get("title", "")
        for v in _select(conn, "history_visits", ["id", "url", "visit_time", "history_item"]):
            hist.append([browser, source_file, digest, v.get("url", ""),
                         titles.get(v.get("history_item"), ""), "", "", _safari_s(v.get("visit_time")),
                         "", ""])
    dcols = _table_cols(conn, "downloads")
    if dcols is not None:
        if "url" not in dcols:
            flags.append("schema_drift:downloads")
        else:
            for r in _select(conn, "downloads", ["url", "target_path", "path", "start_time",
                                                 "end_time", "total_bytes", "state"]):
                dl.append([browser, source_file, digest, r.get("url", ""),
                           r.get("target_path") or r.get("path") or "",
                           _safari_s(r.get("start_time")), _safari_s(r.get("end_time")),
                           r.get("total_bytes", ""), r.get("state", ""), ""])
    return hist, dl, ck


def _write_browser_csvs(dest: Path, collection: str, hist, dl, ck) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    # Parser rows are [browser, source_file, sha256, ...]; headers expect
    # [collection, source_file, sha256, browser, ...].
    def _reorder(r):
        return [r[1], r[2], r[0]] + r[3:]
    write_csv(dest / "browser_history.csv", BROWSER_HISTORY_HEADERS,
              [[collection] + _reorder(r) for r in hist])
    write_csv(dest / "browser_downloads.csv", BROWSER_DOWNLOADS_HEADERS,
              [[collection] + _reorder(r) for r in dl])
    write_csv(dest / "browser_cookies.csv", BROWSER_COOKIES_HEADERS,
              [[collection] + _reorder(r) for r in ck])


def parse_browser_sqlite(extract: Path, dest: Path, collection: str) -> dict:
    """Parse every browser SQLite DB under extract; write the three CSVs."""
    hist, dl, ck, all_flags = [], [], [], []
    for p in sorted(walk_all(extract), key=lambda q: q.as_posix()):
        if p.name.lower() not in BROWSER_BASENAMES:
            continue
        h, d, c, fl = _parse_browser_db(p, dest, collection)
        hist += h; dl += d; ck += c
        for f in fl:
            if f not in all_flags:
                all_flags.append(f)
    _write_browser_csvs(dest, collection, hist, dl, ck)
    return {"history": len(hist), "downloads": len(dl), "cookies": len(ck), "flags": all_flags}


def parse_browser_file(path: Path, dest: Path, collection: str) -> dict:
    """Parse one loose browser DB in place; write the three CSVs."""
    h, d, c, fl = _parse_browser_db(path, dest, collection)
    _write_browser_csvs(dest, collection, h, d, c)
    return {"history": len(h), "downloads": len(d), "cookies": len(c), "flags": fl}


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


# --- email_mailbox (I3): stdlib email only; PST/OST/EDB/MSG queue to worker ---
EMAIL_MESSAGE_FIELDS = ("collection", "source_file", "sha256", "format", "ts",
                        "from", "to", "cc", "subject", "message_id",
                        "attachment_count", "attachments", "flags")
EMAIL_ATTACHMENT_FIELDS = ("collection", "source_file", "file_sha256", "message_id",
                           "filename", "content_type", "size", "sha256", "flags")
EMAIL_QUEUED_FIELDS = ("collection", "source_file", "sha256", "format", "flags")
# Binary mailbox formats: magic/path detection only. Never parsed, executed,
# or decrypted on the Windows mill; the Linux worker owns readpst/libpst.
EMAIL_BINARY_SUFFIXES = (".pst", ".ost", ".edb", ".msg")
EMAIL_BINARY_MAGIC = (b"\x21\x22SD\x42\x43\x00\x00", b"\x21\x22SD\x42\x43\x00\x01",
                      b"\xf3\x26\x89\x4e", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")


def _email_format(path: Path, head: bytes = b"") -> str | None:
    """'mbox'/'eml' for stdlib-parseable files, 'pst'/'ost'/'edb'/'msg' for
    queued binary formats, else None. Magic beats extension."""
    if head.startswith(EMAIL_BINARY_MAGIC):
        return "msg" if head.startswith(b"\xd0\xcf\x11\xe0") else (
            "edb" if head.startswith(b"\xf3\x26\x89\x4e") else "pst")
    suffix = path.suffix.lower()
    if suffix == ".mbox":
        return "mbox"
    if suffix == ".eml":
        return "eml"
    if suffix in EMAIL_BINARY_SUFFIXES:
        return suffix[1:]
    return None


def _email_header(msg, name: str) -> str:
    try:
        value = msg[name]
    except Exception:
        return ""
    return str(value) if value is not None else ""


def _email_ts(msg) -> tuple[str, bool]:
    """UTC ISO-8601 ts from Date, or ('', True) when missing/unparseable."""
    raw = _email_header(msg, "Date")
    if not raw:
        return "", True
    try:
        from email.utils import parsedate_to_datetime
        dt = parsedate_to_datetime(raw)
    except (TypeError, ValueError, OverflowError):
        return "", True
    if dt is None:
        return "", True
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"), False


def _email_attachments(msg, collection: str, source_file: str, file_sha: str,
                       message_id: str) -> tuple[list[dict], list[str]]:
    """Walk nested MIME; hash attachment payloads in memory, never write them
    (and never run them). Returns (attachment rows, 'name|sha256|size' parts)."""
    rows: list[dict] = []
    parts: list[str] = []
    try:
        leaves = list(msg.walk())
    except Exception:
        return rows, parts
    for part in leaves:
        if part.is_multipart():
            continue
        filename = part.get_filename()
        if not filename:
            continue
        try:
            payload = part.get_payload(decode=True)
        except Exception:
            payload = None
        if payload is None:
            continue
        digest = hashlib.sha256(payload).hexdigest()
        rows.append({"collection": collection, "source_file": source_file,
                     "file_sha256": file_sha, "message_id": message_id,
                     "filename": filename,
                     "content_type": part.get_content_type() or "",
                     "size": len(payload), "sha256": digest, "flags": ""})
        parts.append(f"{filename}|{digest}|{len(payload)}")
    return rows, parts


def _email_message_row(msg, collection: str, source_file: str, file_sha: str,
                       fmt: str, seen_ids: set[str]) -> tuple[dict, list[dict]]:
    ts, missing_date = _email_ts(msg)
    message_id = _email_header(msg, "Message-ID")
    flags: list[str] = []
    if missing_date:
        flags.append("missing_date")
    if message_id and message_id in seen_ids:
        flags.append("duplicate_message_id")
    if message_id:
        seen_ids.add(message_id)
    att_rows, att_parts = _email_attachments(msg, collection, source_file, file_sha, message_id)
    row = {"collection": collection, "source_file": source_file, "sha256": file_sha,
           "format": fmt, "ts": ts, "from": _email_header(msg, "From"),
           "to": _email_header(msg, "To"), "cc": _email_header(msg, "Cc"),
           "subject": _email_header(msg, "Subject"), "message_id": message_id,
           "attachment_count": len(att_rows), "attachments": ";".join(att_parts),
           "flags": ";".join(flags)}
    return row, att_rows


def _parse_eml_file(path: Path, collection: str, seen_ids: set[str]):
    from email import policy
    from email.parser import BytesParser
    try:
        with open(path, "rb") as f:
            msg = BytesParser(policy=policy.default).parse(f)
    except (OSError, ValueError):
        return [], [], 1
    sha = sha256_file(path)
    row, att_rows = _email_message_row(msg, collection, path.name, sha, "eml", seen_ids)
    return [row], att_rows, 0


def _parse_mbox_file(path: Path, collection: str, seen_ids: set[str]):
    import mailbox
    rows: list[dict] = []
    att_rows: list[dict] = []
    malformed = 0
    sha = sha256_file(path)
    box = None
    try:
        box = mailbox.mbox(str(path))
        for msg in box:
            try:
                row, parts = _email_message_row(msg, collection, path.name, sha, "mbox", seen_ids)
            except Exception:
                malformed += 1
                continue
            rows.append(row)
            att_rows.extend(parts)
    except (OSError, ValueError):
        malformed += 1
    finally:
        if box is not None:
            box.close()
    return rows, att_rows, malformed


def _write_email_csv(path: Path, rows: list[dict], fields: tuple[str, ...]) -> None:
    if not rows:
        return
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(fields))
        w.writeheader()
        for row in rows:
            w.writerow({k: row.get(k, "") for k in fields})


def parse_email_file(path: Path, dest: Path, collection: str) -> dict:
    """Parse one loose .mbox/.eml in place; queue binary mailbox formats."""
    fmt = _email_format(path, probe_header(path))
    if fmt in ("mbox", "eml"):
        rows, att_rows, malformed = (_parse_mbox_file if fmt == "mbox" else _parse_eml_file)(
            path, collection, set())
        _write_email_csv(dest / "email_messages.csv", rows, EMAIL_MESSAGE_FIELDS)
        _write_email_csv(dest / "email_attachments.csv", att_rows, EMAIL_ATTACHMENT_FIELDS)
        return {"email_rows": len(rows), "email_attachments": len(att_rows),
                "email_queued": 0, "email_malformed": malformed}
    if fmt:
        _write_email_csv(dest / "email_queued.csv",
                         [{"collection": collection, "source_file": path.name,
                           "sha256": sha256_file(path), "format": fmt,
                           "flags": "queued_for_worker"}], EMAIL_QUEUED_FIELDS)
        return {"email_rows": 0, "email_attachments": 0, "email_queued": 1,
                "email_malformed": 0}
    return {"email_rows": 0, "email_attachments": 0, "email_queued": 0,
            "email_malformed": 0}


def parse_email_logs(extract: Path, dest: Path, collection: str) -> dict:
    """Extracted-tree email stage: parse .mbox/.eml, queue PST/OST/EDB/MSG.
    No bodies are written; attachment payloads are hashed in memory only."""
    rows: list[dict] = []
    att_rows: list[dict] = []
    queued: list[dict] = []
    malformed = 0
    seen_ids: set[str] = set()
    for p in sorted(walk_all(extract), key=lambda q: q.as_posix()):
        fmt = _email_format(p, probe_header(p))
        if fmt in ("mbox", "eml"):
            r, a, m = (_parse_mbox_file if fmt == "mbox" else _parse_eml_file)(
                p, collection, seen_ids)
            rows.extend(r)
            att_rows.extend(a)
            malformed += m
        elif fmt:
            queued.append({"collection": collection, "source_file": p.name,
                           "sha256": sha256_file(p), "format": fmt,
                           "flags": "queued_for_worker"})
    _write_email_csv(dest / "email_messages.csv", rows, EMAIL_MESSAGE_FIELDS)
    _write_email_csv(dest / "email_attachments.csv", att_rows, EMAIL_ATTACHMENT_FIELDS)
    _write_email_csv(dest / "email_queued.csv", queued, EMAIL_QUEUED_FIELDS)
    return {"email_rows": len(rows), "email_attachments": len(att_rows),
            "email_queued": len(queued), "email_malformed": malformed}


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


# --- I2: network_flow + zeek (stdlib only, Windows mill) -------------------
# network_flows.csv: collection,source_file,sha256,ts,src,dst,srcport,
# dstport,protocol,bytes,packets,action,flags. ts is the flow start epoch.
# zeek_<path>.csv: collection,source_file,sha256 + every #field in order
# (unknown fields preserved) + flags. Unset/empty literals map to "".
_FLOW_PROTO = {"1": "icmp", "6": "tcp", "17": "udp"}
_FLOW_ALIASES = {
    "ts": ("ts", "start", "start_epoch", "start_time", "timestamp", "first_seen"),
    "src": ("src", "srcaddr", "src_ip", "source", "source_ip", "orig_h", "src_addr"),
    "dst": ("dst", "dstaddr", "dst_ip", "destination", "destination_ip", "resp_h", "dst_addr"),
    "srcport": ("srcport", "src_port", "source_port", "orig_p"),
    "dstport": ("dstport", "dst_port", "destination_port", "resp_p"),
    "protocol": ("protocol", "proto", "ip_protocol"),
    "bytes": ("bytes", "byte_count", "octets", "total_bytes"),
    "packets": ("packets", "packet_count", "count"),
    "action": ("action", "log_status", "status"),
}
_FLOW_TEXT_RE = re.compile(
    r"^[2345]\s+\S+\s+\S+\s+\S+\s+\S+\s+\d+\s+\d+\s+\d+\s+\d+\s+\d+\s+\d+\s+\d+\s+(ACCEPT|REJECT|OK|NODATA)\b")
_FLOW_STD_ORDER = ("version", "account_id", "interface_id", "src", "dst", "srcport",
                   "dstport", "protocol", "packets", "bytes", "ts", "end", "action", "log_status")


def _flow_row(collection, source_file, sha, vals: dict, flags="") -> dict:
    proto = str(vals.get("protocol", "")).strip()
    return {"collection": collection, "source_file": source_file, "sha256": sha,
            "ts": str(vals.get("ts", "")), "src": str(vals.get("src", "")),
            "dst": str(vals.get("dst", "")), "srcport": str(vals.get("srcport", "")),
            "dstport": str(vals.get("dstport", "")),
            "protocol": _FLOW_PROTO.get(proto, proto),
            "bytes": str(vals.get("bytes", "")), "packets": str(vals.get("packets", "")),
            "action": str(vals.get("action", "")).upper(), "flags": flags}


def _flow_from_fields(fields: list[str], values: list[str]) -> dict | None:
    """Map a positional row via a header (or the VPC v2 standard order)."""
    if len(values) < len(fields):
        return None
    vals = {}
    for name, v in zip(fields, values):
        key = name.strip().lower()
        for canon, aliases in _FLOW_ALIASES.items():
            if key in aliases:
                vals.setdefault(canon, v)
                break
    if "src" not in vals or "dst" not in vals:
        return None
    return vals


def _parse_flow_text(path: Path, collection: str, source_file: str, sha: str):
    rows, malformed, header = [], 0, None
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.rstrip("\r\n")
            if not line.strip():
                continue
            parts = line.split()
            if parts[0] == "version" and len(parts) >= 10:  # VPC header line
                header = parts
                continue
            if header is None and _FLOW_TEXT_RE.match(line):
                vals = _flow_from_fields(list(_FLOW_STD_ORDER), parts)
            elif header is not None:
                vals = _flow_from_fields(header, parts)
            else:
                vals = None
            if vals is None:
                malformed += 1
            else:
                rows.append(_flow_row(collection, source_file, sha, vals))
    return rows, malformed


def _parse_flow_csv(path: Path, collection: str, source_file: str, sha: str):
    rows, malformed = [], 0
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as f:
        reader = csv.reader(f)
        header = next(reader, None)
        if not header or not _flow_from_fields(header, [""] * len(header)):
            return rows, 1
        for values in reader:
            if not values or not any(v.strip() for v in values):
                continue
            vals = _flow_from_fields(header, values)
            if vals is None:
                malformed += 1
            else:
                rows.append(_flow_row(collection, source_file, sha, vals))
    return rows, malformed


def _parse_flow_json(path: Path, collection: str, source_file: str, sha: str):
    rows, malformed = [], 0
    try:
        text = path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return rows, 1
    records = []
    try:
        parsed = json.loads(text)
        records = parsed if isinstance(parsed, list) else [parsed]
    except json.JSONDecodeError:
        for line in text.splitlines():
            if not line.strip():
                continue
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                malformed += 1
    for rec in records:
        if not isinstance(rec, dict):
            malformed += 1
            continue
        vals = {}
        for canon, aliases in _FLOW_ALIASES.items():
            for a in aliases:
                if a in rec and rec[a] not in (None, ""):
                    vals[canon] = rec[a]
                    break
        if "src" not in vals or "dst" not in vals:
            malformed += 1
        else:
            rows.append(_flow_row(collection, source_file, sha, vals))
    return rows, malformed


def _is_flow_file(path: Path) -> bool:
    if path.suffix.lower() in (".ipfix", ".nfcapd"):
        return True
    head = probe_header(path, 8192).decode("utf-8", errors="replace")
    if not head.strip():
        return False
    if _FLOW_TEXT_RE.match(head.splitlines()[0]):
        return True
    if path.suffix.lower() == ".csv":
        first = head.splitlines()[0].lower()
        return any(a in first for a in ("srcaddr", "src_ip", "srcaddr", "source_ip", "orig_h"))
    if path.suffix.lower() in (".json", ".jsonl"):
        return any(k in head for k in ('"srcaddr"', '"src_ip"', '"source_ip"', '"orig_h"'))
    return False


def _parse_flow_file(path: Path, collection: str, source_file: str, sha: str):
    if path.suffix.lower() in (".ipfix", ".nfcapd"):
        return [], 0  # binary NetFlow/IPFIX: worker-only, never decoded here
    if path.suffix.lower() == ".csv":
        return _parse_flow_csv(path, collection, source_file, sha)
    if path.suffix.lower() in (".json", ".jsonl"):
        return _parse_flow_json(path, collection, source_file, sha)
    return _parse_flow_text(path, collection, source_file, sha)


def _zeek_unescape(s: str) -> str:
    return s.replace("\\x09", "\t").replace("\\t", "\t").replace("\\x20", " ")


def _flatten_zeek(obj, prefix=""):
    out = {}
    for k, v in obj.items():
        key = f"{prefix}.{k}" if prefix else str(k)
        if isinstance(v, dict):
            out.update(_flatten_zeek(v, key))
        elif isinstance(v, list):
            out[key] = ",".join("" if x is None else str(x) for x in v)
        else:
            out[key] = "" if v is None else str(v)
    return out


def _write_zeek_csv(path: Path, rows: list[dict], fieldnames: list[str]) -> None:
    if not rows:
        return
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)


def _parse_zeek_tsv(path: Path, collection: str, source_file: str, sha: str):
    """Return ({path: (rows, fieldnames)}, malformed). Handles #close and
    repeated header blocks; data before any #fields counts as malformed."""
    sections: dict[str, tuple[list[dict], list[str]]] = {}
    malformed = 0
    sep, set_sep, empty_lit, unset_lit = "\t", ",", "(empty)", "-"
    fields: list[str] | None = None
    cur_path = ""
    with open(path, newline="", encoding="utf-8", errors="replace") as f:
        for raw in f:
            line = raw.rstrip("\r\n")
            if line.startswith("#"):
                parts = line[1:].split(None, 1)
                key = parts[0] if parts else ""
                rest = parts[1] if len(parts) > 1 else ""
                if key == "separator":
                    sep = _zeek_unescape(rest.strip()) or sep
                elif key == "set_separator":
                    set_sep = rest.strip() or set_sep
                elif key == "empty_field":
                    empty_lit = rest.strip()
                elif key == "unset_field":
                    unset_lit = rest.strip()
                elif key == "path":
                    cur_path = rest.strip()
                elif key == "fields":
                    # #fields is separator-delimited in real Zeek logs, but
                    # fixtures/exports often space-delimit it.
                    fields = rest.split(sep) if sep in rest else rest.split()
                    fields = [x.strip() for x in fields if x.strip()]
                elif key == "close":
                    fields, cur_path = None, ""
                continue
            if not line.strip():
                continue
            if fields is None:
                malformed += 1  # data before #fields (or after #close)
                continue
            try:
                values = next(csv.reader([line], delimiter=sep, quotechar='"',
                                         doublequote=True, strict=False)) if sep in line else line.split()
            except csv.Error:
                malformed += 1
                continue
            if len(values) != len(fields):
                malformed += 1
                continue
            row = {"collection": collection, "source_file": source_file, "sha256": sha}
            for name, v in zip(fields, values):
                row[name] = "" if v in (unset_lit, empty_lit) else v
            row["flags"] = ""
            sections.setdefault(cur_path or path.stem, ([], fields))[0].append(row)
    return sections, malformed


def _parse_zeek_json(path: Path, collection: str, source_file: str, sha: str):
    rows, malformed, cur_path = [], 0, path.stem
    for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            malformed += 1
            continue
        if not isinstance(rec, dict) or "x-zeek" not in rec:
            malformed += 1
            continue
        meta = rec.pop("x-zeek", {})
        if isinstance(meta, dict) and meta.get("path"):
            cur_path = str(meta["path"])
        row = {"collection": collection, "source_file": source_file, "sha256": sha}
        row.update(_flatten_zeek(rec))
        row["flags"] = ""
        rows.append(row)
    return {cur_path: (rows, [])}, malformed


def _is_zeek_file(path: Path) -> bool:
    head = probe_header(path, 8192).decode("utf-8", errors="replace")
    if "#separator" in head and "#fields" in head:
        return True
    return '"x-zeek"' in head


def _parse_zeek_file(path: Path, collection: str, source_file: str, sha: str):
    if path.suffix.lower() in (".json", ".jsonl"):
        return _parse_zeek_json(path, collection, source_file, sha)
    return _parse_zeek_tsv(path, collection, source_file, sha)


def _safe_zeek_name(p: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", p).strip("._") or "log"


def parse_network_file(path: Path, dest: Path, kind: str, collection: str) -> dict:
    """Parse one flow/zeek file into CSVOutput/<collection>/*.csv.
    Returns counts; malformed rows are counted, never fatal."""
    sha = sha256_file(path)
    source_file = path.name
    if kind == "network_flow":
        rows, malformed = _parse_flow_file(path, collection, source_file, sha)
        return {"flow_rows": len(rows), "malformed": malformed, "rows": rows}
    sections, malformed = _parse_zeek_file(path, collection, source_file, sha)
    total = 0
    for pth, (rows, fields) in sections.items():
        if not rows:
            continue
        names = list(fields) if fields else []
        for r in rows:  # preserve unknown fields, first-seen order
            for k in r:
                if k not in ("collection", "source_file", "sha256", "flags") and k not in names:
                    names.append(k)
        _write_zeek_csv(dest / f"zeek_{_safe_zeek_name(pth)}.csv", rows,
                        ["collection", "source_file", "sha256", *names, "flags"])
        total += len(rows)
    return {"zeek_rows": total, "malformed": malformed}


def parse_network_logs(extract: Path, dest: Path, kind: str, collection: str) -> dict:
    """Walk an extracted tree, parsing every flow/zeek file found."""
    counts = {"flow_rows": 0, "zeek_rows": 0, "malformed": 0}
    flow_rows: list[dict] = []
    for p in sorted(walk_all(extract), key=lambda q: q.as_posix()):
        if kind == "network_flow" and _is_flow_file(p):
            r = parse_network_file(p, dest, kind, collection)
            flow_rows.extend(r.get("rows", []))
        elif kind == "zeek" and _is_zeek_file(p):
            r = parse_network_file(p, dest, kind, collection)
        else:
            continue
        for k in counts:
            counts[k] += r.get(k, 0)
    if flow_rows:
        write_rows(dest / "network_flows.csv", flow_rows)
    return counts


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
                    ".json.gz", ".jsonl", ".json", ".csv.gz", ".csv",
                    ".db", ".sqlite", ".db3", ".sql",
                    ".mbox", ".eml", ".pst", ".ost", ".edb", ".msg",
                    ".pcap", ".pcapng", ".ab"):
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


MOBILE_INVENTORY_HEADERS = ["collection", "source_file", "sha256", "platform",
                            "encrypted", "size", "flags"]


def write_mobile_inventory(dest: Path, name: str, root: Path, flags: list[str]) -> None:
    """Hash-only inventory for a mobile_backup collection.

    Windows mill: hash each backup artifact in place and record platform /
    encrypted state from the detection flags. Never opens Manifest.db
    contents, never decompresses or decrypts a .ab, never extracts backup
    file contents. Full mapping is the Linux worker's mobile_parse stage.
    """
    if root.is_file():
        targets = [root]
    else:
        targets = sorted(
            (q for q in walk_all(root)
             if q.name.lower() in ("manifest.db", "info.plist", "manifest.plist")
             or q.suffix.lower() == ".ab"),
            key=lambda q: q.as_posix())
    platform = "ios" if any(q.name.lower() == "manifest.db" for q in targets) else "android"
    encrypted = "encrypted_backup" in flags
    rows = []
    for q in targets:
        try:
            size = q.stat().st_size
        except OSError:
            size = 0
        rows.append([name, q.name, sha256_file(q), platform,
                     "true" if encrypted else "false", size, ";".join(flags)])
    write_csv(dest / "mobile_backup_inventory.csv", MOBILE_INVENTORY_HEADERS, rows)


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
        if loose_kind == "email_mailbox":
            # Loose .mbox/.eml: parse in place (stdlib). Binary PST/OST/EDB/
            # MSG: hash in place, queue to the Linux worker, never parse.
            dest.mkdir(parents=True, exist_ok=True)
            if _email_format(item, probe_header(item)) in ("mbox", "eml"):
                counts = parse_email_file(item, dest, name)
                report = {"script_version": SCRIPT_VERSION, "collection": name,
                          "status": "ok", "host": name, "kind": loose_kind,
                          "archive": item.name, "archive_sha256": archive_sha256,
                          "source": str(item), "results": str(dest),
                          "completed_at": utc_now(), "plan": plan_stages(loose_kind),
                          "users": [], "user_count": 0, "windows": None,
                          "email_rows": counts["email_rows"],
                          "email_attachments": counts["email_attachments"],
                          "email_queued": counts["email_queued"],
                          "email_malformed": counts["email_malformed"]}
                if loose_flags:
                    report["flags"] = loose_flags
                write_marker(dest, report)
                return report
            report = queued_report(item, name, loose_kind, loose_flags, archive_sha256)
            report["plan"]["email_parse"] = "queued"
            report["results"] = str(dest)
            write_marker(dest, report)
            (out_root / f"{name}.COMPLETE").write_text(
                json.dumps(report, indent=2), encoding="utf-8")
            return report
        if loose_kind == "identity_logs":
            dest.mkdir(parents=True, exist_ok=True)
            rows, id_flags = parse_identity(item, dest, collection=name)
            report = {"script_version": SCRIPT_VERSION, "collection": name, "status": "ok",
                      "host": name, "kind": "identity_logs", "archive": item.name,
                      "archive_sha256": archive_sha256, "source": str(item),
                      "extract": None, "results": str(dest), "completed_at": utc_now(),
                      "plan": plan_stages("identity_logs"), "flags": list(id_flags),
                      "users": [], "user_count": 0, "conn_rows": 0, "sys_rows": 0,
                      "history_rows": 0, "esxi_hits": 0, "linux_hits": 0,
                      "identity_rows": len(rows), "windows": None,
                      "digest": {"files": 1, "sha256": archive_sha256} if archive_sha256 else {"files": 0, "sha256": None}}
            write_marker(dest, report)
            (out_root / f"{name}.COMPLETE").write_text(json.dumps(report, indent=2), encoding="utf-8")
            return report
        if loose_kind == "container_image":
            # List-only inventory, hash in place, queue: no extraction.
            dest.mkdir(parents=True, exist_ok=True)
            rows, c_flags = container_inventory(item, name, archive_sha256)
            write_container_inventory(dest / "container_inventory.csv", rows)
            report = queued_report(item, name, loose_kind,
                                   list(loose_flags) + list(c_flags), archive_sha256)
            report["results"] = str(dest)
            report["container_rows"] = len(rows)
            write_marker(dest, report)
            (out_root / f"{name}.COMPLETE").write_text(
                json.dumps(report, indent=2), encoding="utf-8")
            return report
        if loose_kind == "database":
            dest.mkdir(parents=True, exist_ok=True)
            rows, db_flags, sql_only = parse_database(item, dest, collection=name)
            if sql_only or "encrypted_database" in db_flags:
                report = queued_report(item, name, loose_kind,
                                       list(loose_flags) + list(db_flags), archive_sha256)
                if sql_only:
                    report["plan"] = plan_stages("database", format="sql_dump")
                report["results"] = str(dest)
                report["database_rows"] = len(rows)
            else:
                report = {"script_version": SCRIPT_VERSION, "collection": name, "status": "ok",
                          "host": name, "kind": "database", "archive": item.name,
                          "archive_sha256": archive_sha256, "source": str(item),
                          "extract": None, "results": str(dest), "completed_at": utc_now(),
                          "plan": plan_stages("database"), "flags": list(loose_flags) + list(db_flags),
                          "users": [], "user_count": 0, "conn_rows": 0, "sys_rows": 0,
                          "history_rows": 0, "esxi_hits": 0, "linux_hits": 0,
                          "database_rows": len(rows), "windows": None,
                          "digest": {"files": 1, "sha256": archive_sha256} if archive_sha256 else {"files": 0, "sha256": None}}
            write_marker(dest, report)
            (out_root / f"{name}.COMPLETE").write_text(json.dumps(report, indent=2), encoding="utf-8")
            return report
        if loose_kind in ("network_flow", "zeek"):
            # Loose flow/zeek file: parse in place (stdlib), no extraction.
            dest.mkdir(parents=True, exist_ok=True)
            counts = parse_network_file(item, dest, loose_kind, name)
            report = {"script_version": SCRIPT_VERSION, "collection": name,
                      "status": "ok", "host": name, "kind": loose_kind,
                      "archive": item.name, "archive_sha256": archive_sha256,
                      "source": str(item), "results": str(dest),
                      "completed_at": utc_now(), "plan": plan_stages(loose_kind),
                      "users": [], "user_count": 0, "windows": None,
                      "flow_rows": counts.get("flow_rows", 0),
                      "zeek_rows": counts.get("zeek_rows", 0),
                      "network_malformed": counts.get("malformed", 0)}
            if loose_flags:
                report["flags"] = loose_flags
            write_marker(dest, report)
            return report
        if loose_kind == "browser_artifacts":
            dest.mkdir(parents=True, exist_ok=True)
            counts = parse_browser_file(item, dest, name)
            report = {"script_version": SCRIPT_VERSION, "collection": name, "status": "ok",
                      "host": name, "kind": loose_kind, "archive": item.name,
                      "archive_sha256": archive_sha256, "source": str(item),
                      "extract": None, "results": str(dest), "completed_at": utc_now(),
                      "plan": plan_stages(loose_kind), "users": [], "user_count": 0,
                      "conn_rows": 0, "sys_rows": 0, "history_rows": counts["history"],
                      "esxi_hits": 0, "linux_hits": 0, "windows": None,
                      "browser_counts": counts,
                      "digest": {"files": 1, "sha256": archive_sha256} if archive_sha256 else {"files": 0, "sha256": None}}
            if loose_flags or counts["flags"]:
                report["flags"] = list(dict.fromkeys(loose_flags + counts["flags"]))
            write_marker(dest, report)
            return report
        if loose_kind == "mobile_backup":
            # Hash + inventory only; mobile_parse runs on the Linux worker.
            dest.mkdir(parents=True, exist_ok=True)
            write_mobile_inventory(dest, name, item, loose_flags)
            report = queued_report(item, name, loose_kind, loose_flags, archive_sha256)
            report["results"] = str(dest)
            write_marker(dest, report)
            (out_root / f"{name}.COMPLETE").write_text(
                json.dumps(report, indent=2), encoding="utf-8")
            return report
        if loose_kind in ("disk_image", "memory_image", "network_pcap"):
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
    if kind == "container_image":
        # Extracted tree (e.g. zip): inventory in place, queue; no layer
        # extraction beyond what the archive already unpacked.
        dest.mkdir(parents=True, exist_ok=True)
        rows, c_flags = container_inventory(extract, name, archive_sha256)
        write_container_inventory(dest / "container_inventory.csv", rows)
        report = queued_report(item, name, kind, list(kind_flags) + list(c_flags),
                               archive_sha256)
        report["results"] = str(dest)
        report["extract"] = str(extract)
        report["digest"] = tree_digest(extract)
        report["container_rows"] = len(rows)
        write_marker(dest, report)
        (out_root / f"{name}.COMPLETE").write_text(
            json.dumps(report, indent=2), encoding="utf-8")
        return report
    if kind == "database":
        dest.mkdir(parents=True, exist_ok=True)
        rows, db_flags, sql_only = parse_database(extract, dest, collection=name)
        if sql_only or "encrypted_database" in db_flags:
            report = queued_report(item, name, kind, list(kind_flags) + list(db_flags),
                                   archive_sha256)
            if sql_only:
                report["plan"] = plan_stages("database", format="sql_dump")
            report["results"] = str(dest)
            report["extract"] = str(extract)
            report["digest"] = tree_digest(extract)
            report["database_rows"] = len(rows)
            write_marker(dest, report)
            (out_root / f"{name}.COMPLETE").write_text(
                json.dumps(report, indent=2), encoding="utf-8")
            return report
        # SQLite tree: fall through to the shared ok-report path below.
        _db_rows, _db_flags = len(rows), db_flags
    if kind in ("disk_image", "memory_image", "network_pcap"):
        # Image/pcap inside an archive/dir: queue (no UAC/Windows parsing) and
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
    if kind == "mobile_backup":
        # Inventory + hash only on the Windows mill; Manifest.db mapping
        # and .ab listing are the Linux worker's mobile_parse stage.
        dest.mkdir(parents=True, exist_ok=True)
        write_mobile_inventory(dest, name, extract, kind_flags)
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
    if plan["network_logs"] == "run":
        counts = parse_network_logs(extract, dest, kind, name)
        report["flow_rows"] = counts["flow_rows"]
        report["zeek_rows"] = counts["zeek_rows"]
        report["network_malformed"] = counts["malformed"]
        if kind_flags:
            report["flags"] = kind_flags
        users = collect_users(extract, [])
        report["users"] = users
        report["user_count"] = len(users)
        write_marker(dest, report)
        return report
    if plan["email_parse"] == "run":
        counts = parse_email_logs(extract, dest, name)
        report["email_rows"] = counts["email_rows"]
        report["email_attachments"] = counts["email_attachments"]
        report["email_queued"] = counts["email_queued"]
        report["email_malformed"] = counts["email_malformed"]
        if counts["email_rows"] == 0 and counts["email_queued"]:
            report["status"] = "queued"
            report["plan"]["email_parse"] = "queued"
        if kind_flags:
            report["flags"] = kind_flags
        users = collect_users(extract, [])
        report["users"] = users
        report["user_count"] = len(users)
        write_marker(dest, report)
        return report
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
    if plan["browser_sqlite"] == "run":
        browser_counts = parse_browser_sqlite(extract, dest, name)
        report["browser_counts"] = browser_counts
        report["history_rows"] = browser_counts["history"]
        if kind_flags or browser_counts["flags"]:
            report["flags"] = list(dict.fromkeys(kind_flags + browser_counts["flags"]))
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
    if plan["identity_logs"] == "run":
        id_rows, id_flags = parse_identity(extract, dest, collection=name)
        report["identity_rows"] = len(id_rows)
        if id_flags:
            report["flags"] = list(id_flags)
    if kind == "database":
        report["database_rows"] = _db_rows
        if _db_flags:
            report["flags"] = list(_db_flags)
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
                    if any(suf == s or suf.endswith(s) for s in LOOSE_SUFFIXES) or low in BROWSER_BASENAMES:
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
