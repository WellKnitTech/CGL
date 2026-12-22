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
import sys
import tarfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

try:
    SCRIPT_VERSION = next(p.read_text().strip() for p in (Path(__file__).resolve().parent.parent / "VERSION", Path(__file__).with_name("VERSION")) if p.is_file())
except (OSError, StopIteration):
    SCRIPT_VERSION = "5.0.0-dev"
STAGE_MARKER = ".COMPLETE"
LOCK_NAME = ".ftp.lock"

WINDOWS_STAGES = ("json_csv", "recmd", "hayabusa")
UAC_STAGES = ("synology_sqlite", "esxi_logs", "linux_common", "linux_logs")
CORE = ("extract", "classify", "digest")

SYN_DB_BASENAMES = {
    ".synoconndb": "SYNOCONNDB",
    "synoconndb": "SYNOCONNDB",
    ".synosysdb": "SYNOSYSDB",
    "synosysdb": "SYNOSYSDB",
    ".synosyslogdb": "SYNOSYSLOGDB",
}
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
    plan = {s: "skip" for s in CORE + WINDOWS_STAGES + UAC_STAGES}
    for s in CORE:
        plan[s] = "run"
    if kind == "velo_windows":
        for s in WINDOWS_STAGES:
            plan[s] = "run"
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
    has_syn = any("synolog" in p for p in paths) or any(p.split("/")[-1] in SYN_DB_BASENAMES for p in paths)
    has_esx = any(p.endswith(x) for p in paths for x in ("vmkernel.log", "hostd.log", "shell.log")) or "-esxi-" in name or os_line == "esxi"
    has_mac = os_line in ("darwin", "macos", "osx") or uname_txt.startswith("darwin") or "-macos-" in name or "-darwin-" in name or any("/private/var/log" in p or "/library/logs" in p for p in paths)
    has_unix = os_line in ("freebsd", "openbsd", "netbsd", "solaris", "sunos", "aix", "netscaler") or uname_txt.startswith(("freebsd", "openbsd", "netbsd", "sunos")) or any("/var/adm/" in p for p in paths)
    if has_uac or has_syn or (has_esx and not has_velo):
        if has_syn:
            return "uac_synology"
        if has_esx:
            return "uac_esxi"
        if has_mac:
            return "uac_macos"
        if has_unix:
            return "uac_unix"
        if has_uac:
            return "uac_linux"
    if has_mac and not has_velo:
        return "uac_macos"
    if has_unix and not has_velo:
        return "uac_unix"
    if has_velo:
        return "velo_windows"
    return "unknown"


def extract_archive(src: Path, dest: Path) -> bool:
    if dest.is_symlink():
        return False
    dest.mkdir(parents=True, exist_ok=True)
    suf = "".join(src.suffixes).lower()
    try:
        if src.is_dir():
            shutil.copytree(src, dest, dirs_exist_ok=True)
            return True
        if suf.endswith(".zip"):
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


def copy_sqlite_trio(db_path: Path, tmp_dir: Path) -> Path:
    dest = tmp_dir / db_path.name
    shutil.copy2(db_path, dest)
    for suffix in ("-wal", "-shm"):
        sibling = db_path.with_name(db_path.name + suffix)
        if sibling.is_file():
            shutil.copy2(sibling, dest.with_name(dest.name + suffix))
    return dest


def dump_sqlite(db_path: Path, out_csv: Path) -> int:
    tmp = out_csv.parent / "_sqlite_copy"
    tmp.mkdir(parents=True, exist_ok=True)
    copied = copy_sqlite_trio(db_path, tmp)
    conn = sqlite3.connect(sqlite_ro_uri(copied), uri=True)
    conn.row_factory = sqlite3.Row
    try:
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        table = "logs" if "logs" in tables else (tables[0] if tables else None)
        if not table:
            return 0
        rows = list(conn.execute(f'SELECT * FROM "{table}"'))
        if not rows:
            return 0
        cols = [d[0] for d in conn.execute(f'PRAGMA table_info("{table}")')]
        with open(out_csv, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=cols)
            w.writeheader()
            for r in rows:
                w.writerow({c: r[c] for c in cols})
        return len(rows)
    except Exception as e:
        logging.error("sqlite dump %s: %s", db_path, e)
        return 0
    finally:
        conn.close()


def dump_synology_csv(extract: Path, dest: Path) -> tuple[int, int]:
    conn_n = sys_n = 0
    for p in walk_all(extract):
        key = p.name.lower()
        if key not in SYN_DB_BASENAMES:
            continue
        label = SYN_DB_BASENAMES[key]
        n = dump_sqlite(p, dest / f"{label}.csv")
        if label == "SYNOCONNDB":
            conn_n += n
        else:
            sys_n += n
    return conn_n, sys_n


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
        for ext in (".tar.gz", ".tar.bz2", ".tgz", ".tar", ".zip"):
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


def process_one(item: Path, unzip_root: Path, out_root: Path, force_reprocess: bool = False) -> dict:
    name = collection_stem(item)
    if item.is_symlink():
        raise ValueError("symlink collection is not supported")
    archive_sha256 = sha256_file(item) if item.is_file() else None
    extract = safe_collection_dir(unzip_root, name)
    dest = safe_collection_dir(out_root, name)
    if item.is_file():
        if force_reprocess and prior_kind(extract, dest, item.name) != "velo_windows":
            # ponytail: velo force (rmtree + re-extract + marker clear) is owned by the
            # v4.9 Windows pipeline; only UAC/Unix kinds are refreshed here.
            archive_prior_output(dest)
            if extract.exists():
                shutil.rmtree(extract)
        if not extract.exists():
            if not extract_archive(item, extract):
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
    kind = classify(extract, item.name)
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
    if kind == "velo_windows":
        report["windows"] = "queued"
        users = collect_users(extract, extra)
        report["users"] = users
        report["user_count"] = len(users)
        return report
    if plan["synology_sqlite"] == "run":
        c, s = dump_synology_csv(extract, dest)
        report["conn_rows"], report["sys_rows"] = c, s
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
    items = []
    seen = set()
    def add(p: Path):
        key = str(p.resolve()) if p.exists() else str(p)
        if key in seen:
            return
        seen.add(key)
        items.append(p)
    roots = [source] if source.is_dir() else [source.parent]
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
                if suf.endswith((".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2")):
                    add(p)
    if source.is_file():
        add(source)
    elif source.is_dir():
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
                summaries.append(process_one(item, unzip, out, force_reprocess=args.force_reprocess))
            except Exception as exc:
                name = collection_stem(item)
                logging.error("collection %s failed: %s", name, exc)
                fail_report = failed_report(item, exc)
                dest = safe_collection_dir(out, name)
                dest.mkdir(parents=True, exist_ok=True)
                write_marker(dest, fail_report)
                summaries.append(fail_report)
        velo_items = [Path(s["source"]) for s in summaries if s.get("kind") == "velo_windows" and s.get("source")]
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
            windows_report = win.run_velo_windows(velo_items, cfg, config_path, script_dir, args)
            copy_hayabusa_into_hosts(out, summaries)
            for s in summaries:
                if s.get("kind") == "velo_windows":
                    s["windows"] = "v4.9"
                    stage_state = windows_report.get("collections", {}).get(s["collection"], {})
                    s["windows_stages"] = stage_state
                    if any(value == "failed" for value in stage_state.values()) or any(
                        e.get("collection") == s["collection"] for e in windows_report.get("errors", [])
                    ):
                        s["status"] = "failed"
                    s["plan"]["json_csv"] = "run"
                    s["plan"]["recmd"] = "run"
                    s["plan"]["hayabusa"] = "run"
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
