"""Registry of Eric Zimmerman's EZ Tools (and DB Browser for SQLite).

Stdlib-only. The mill runs these as subprocess binaries on Windows; this
module only describes them -- it never downloads or executes anything.

CLI flags verified 2026-12-23 against upstream READMEs / current
release notes (2026.11 suite; AmcacheParser is .NET 10 only, the
other EZ CLI tools also ship .NET Framework 4.7.2 builds — see
ericzimmerman.github.io). Re-verify before changing ``argv``: EZ
Tools CLIs change between releases. SrumECmd has no ``--csvf`` and
its ``-r`` SOFTWARE-hive flag is optional, so its argv omits both;
SBECmd has no ``--csvf`` either (``--dedupe`` writes
``Deduplicated.csv``).

``argv`` templates use placeholders substituted by :func:`build_argv`:

- ``{input}``       artifact file for ``-f`` tools, hive/artifact
                    directory for ``-d`` tools, database for DB Browser
- ``{outdir}``      directory CSV output is written to
- ``{output_name}`` canonical CSV file name (only for tools whose
                    ``--csvf`` flag was verified: MFTECmd, PECmd, LECmd,
                    RBCmd, JLECmd, AmcacheParser)
- ``{sql}``         DB Browser only: SQL script passed via ``-s``

Notes on two non-obvious entries:

- ShellBagsExplorer is a GUI. Its CLI equivalent is SBECmd (same
  ``-d``/``--csv`` shape, no ``--csvf`` -- output names are generated).
  ``exe_names`` lists SBECmd first so ``find_ez_tool`` prefers the CLI;
  ``argv`` is the SBECmd form and ``{input}`` is a directory of hives.
- DB Browser for SQLite has no CSV-export flag. Its CLI is
  ``sqlitebrowser -R -q -s <sql-file> <database>`` (read-only, quit
  after running the script). ``argv`` therefore opens the database
  read-only and runs a caller-supplied SQL script; the caller must
  generate the script (e.g. ``.mode csv`` / ``.output``) if CSV output
  is wanted. It is not a .NET tool (``requires_net == "none"``).
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
import shutil
import sqlite3
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class EzTool:
    name: str
    exe_names: tuple[str, ...]
    artifact_globs: tuple[str, ...]
    output_name: str
    argv: tuple[str, ...]
    requires_net: str = "net10"


EZ_TOOLS: tuple[EzTool, ...] = (
    EzTool(
        name="MFTECmd",
        exe_names=("MFTECmd.exe",),
        artifact_globs=("$MFT", "$J", "$LogFile", "$Boot", "$SDS"),
        output_name="MFTECmd.csv",
        argv=("-f", "{input}", "--csv", "{outdir}", "--csvf", "{output_name}"),
        requires_net="net10|net472",
    ),
    EzTool(
        name="PECmd",
        exe_names=("PECmd.exe",),
        artifact_globs=("*.pf",),
        output_name="PECmd.csv",
        argv=("-f", "{input}", "--csv", "{outdir}", "--csvf", "{output_name}"),
        requires_net="net10|net472",
    ),
    EzTool(
        name="LECmd",
        exe_names=("LECmd.exe",),
        artifact_globs=("*.lnk",),
        output_name="LECmd.csv",
        argv=("-f", "{input}", "--csv", "{outdir}", "--csvf", "{output_name}"),
        requires_net="net10|net472",
    ),
    EzTool(
        name="RBCmd",
        exe_names=("RBCmd.exe",),
        artifact_globs=("$I*", "*.xml"),
        output_name="RBCmd.csv",
        argv=("-f", "{input}", "--csv", "{outdir}", "--csvf", "{output_name}"),
        requires_net="net10|net472",
    ),
    EzTool(
        name="JLECmd",
        exe_names=("JLECmd.exe",),
        artifact_globs=("*Destinations-ms",),
        output_name="JLECmd.csv",
        argv=("-f", "{input}", "--csv", "{outdir}", "--csvf", "{output_name}"),
        requires_net="net10|net472",
    ),
    EzTool(
        name="AmcacheParser",
        exe_names=("AmcacheParser.exe",),
        artifact_globs=("Amcache.hve", "Amcache.hiv", "Inventory*.db"),
        output_name="AmcacheParser.csv",
        argv=("-f", "{input}", "--csv", "{outdir}", "--csvf", "{output_name}"),
        requires_net="net10",
    ),
    EzTool(
        name="ShellBagsExplorer",
        exe_names=("SBECmd.exe", "ShellBagsExplorer.exe"),
        artifact_globs=("NTUSER.DAT", "UsrClass.dat"),
        output_name="ShellBagsExplorer.csv",
        argv=("-d", "{input}", "--csv", "{outdir}", "--dedupe"),
        requires_net="net10|net472",
    ),
    EzTool(
        name="SrumECmd",
        exe_names=("SrumECmd.exe",),
        artifact_globs=("SRUDB.dat",),
        output_name="SrumECmd.csv",
        argv=("-f", "{input}", "--csv", "{outdir}"),
        requires_net="net10|net472",
    ),
    EzTool(
        name="DB Browser",
        exe_names=("DB.Browser.for.SQLite.exe", "sqlitebrowser.exe",
                   "DB Browser for SQLite.exe"),
        artifact_globs=("*.db", "*.sqlite*", "*.db3"),
        output_name="DB Browser.csv",
        argv=("-R", "-q", "-s", "{sql}", "{input}"),
        requires_net="none",
    ),
)

EZ_TOOLS_BY_NAME: dict[str, EzTool] = {tool.name.lower(): tool for tool in EZ_TOOLS}

# ---------------------------------------------------------------------------
# SHA256 allow-list (fail closed, mirroring the Kroll pattern in tools.py).
#
# The mill never executes an EZ exe whose SHA-256 is not pinned. The pin set
# lives in a JSON file next to the tools directory (default name below), or
# at a path given by ``allowlist_path`` / ``config["ez_sha256_allowlist"]``.
# Format: a JSON object mapping an exe basename (case-insensitive) to one
# SHA-256 hex digest or a list of allowed digests (e.g. net10 + net472
# builds), e.g. {"MFTECmd.exe": ["<sha256>", "<sha256>"]}. A missing,
# unreadable, or malformed file, an exe basename with no entry, or a digest
# not in the entry all refuse execution -- there is no fallback.
# ---------------------------------------------------------------------------

EZ_ALLOWLIST_FILENAME = "ez-sha256-allowlist.json"
_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def ez_exe_sha256(path) -> str | None:
    """SHA-256 hex digest of ``path``, or None if it cannot be read."""
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def load_ez_allowlist(path) -> dict[str, frozenset[str]] | None:
    """Load an allow-list file -> {exe basename (lower): frozenset(digests)}.

    Returns None (fail closed) when the file is missing, unreadable,
    not a JSON object, or any entry is not a hex SHA-256 / list of them.
    """
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    allowlist: dict[str, frozenset[str]] = {}
    for name, value in data.items():
        digests = [value] if isinstance(value, str) else value
        if not isinstance(name, str) or not name or not isinstance(digests, list) \
                or not digests or not all(isinstance(d, str) and _HEX64.match(d.lower())
                                          for d in digests):
            return None
        allowlist[name.lower()] = frozenset(d.lower() for d in digests)
    return allowlist


def resolve_ez_allowlist_path(ez_dir=None, config=None, allowlist_path=None):
    """Where the allow-list lives: explicit > config > ``<ez_dir>/`` default."""
    if allowlist_path:
        return Path(allowlist_path)
    if config:
        for key in ("ez_sha256_allowlist", "ez_allowlist"):
            if config.get(key):
                return Path(config[key])
    if ez_dir:
        return Path(ez_dir) / EZ_ALLOWLIST_FILENAME
    return None


def verify_ez_exe(path, allowlist) -> tuple[bool, str | None, str]:
    """Check ``path`` against ``allowlist`` (from :func:`load_ez_allowlist`).

    Returns ``(ok, digest, reason)``; reason is one of ``"ok"``,
    ``"missing_allowlist"`` (no/empty allow-list loaded), ``"not_a_file"``,
    ``"unreadable"``, ``"unlisted"`` (basename has no entry), or
    ``"mismatch"`` (digest not in the entry). Anything but ``"ok"`` must
    refuse execution.
    """
    if not allowlist:
        return False, None, "missing_allowlist"
    if not Path(path).is_file():
        return False, None, "not_a_file"
    digest = ez_exe_sha256(path)
    if digest is None:
        return False, None, "unreadable"
    allowed = allowlist.get(Path(path).name.lower())
    if allowed is None:
        return False, digest, "unlisted"
    if digest not in allowed:
        return False, digest, "mismatch"
    return True, digest, "ok"


def get_ez_tool(name: str) -> EzTool | None:
    """Look up a registry entry by name (case-insensitive), or None."""
    return EZ_TOOLS_BY_NAME.get(name.strip().lower())


def artifact_matches(tool: EzTool, filename: str) -> bool:
    """True if ``filename`` (basename) matches any of the tool's globs."""
    base = Path(filename).name
    return any(fnmatch.fnmatchcase(base.lower(), glob.lower())
               for glob in tool.artifact_globs)


def build_argv(tool: EzTool, input_path, outdir, **extra) -> list[str]:
    """Expand ``tool.argv`` placeholders for one invocation.

    ``input_path``/``outdir`` may be ``str`` or ``Path``. Extra keyword
    arguments fill any remaining placeholders (``sql=...`` for DB Browser).
    Unknown placeholders are left as-is rather than raising, so a future
    flag addition cannot crash a run before the runner handles it.
    """
    values = {
        "input": str(input_path),
        "outdir": str(outdir),
        "output_name": tool.output_name,
        **{key: str(value) for key, value in extra.items()},
    }
    argv = []
    for token in tool.argv:
        for key, value in values.items():
            token = token.replace("{" + key + "}", value)
        argv.append(token)
    return argv


def _search_dir(directory: Path, tool: EzTool) -> Path | None:
    """Find an exe for ``tool`` under ``directory`` (direct, subdir, recursive)."""
    if not directory.is_dir():
        return None
    for exe in tool.exe_names:
        direct = directory / exe
        if direct.is_file():
            return direct
        nested = directory / tool.name / exe
        if nested.is_file():
            return nested
    for exe in tool.exe_names:
        matches = sorted(directory.rglob(exe), key=lambda p: str(p).lower())
        for match in matches:
            if match.is_file():
                return match
    return None


# ---------------------------------------------------------------------------
# Synology SQLite enrichment (DB Browser only; enrichment, never a replacement
# for the Python dump in ftp_5_0.dump_synology_csv, which remains the path
# for Synology UAC collections). Mirrors ftp_5_0.synology_label so both mills
# agree on which files are Synology DBs and what their labels are.
# ---------------------------------------------------------------------------

SYN_DB_BASENAMES: dict[str, str] = {
    ".synoconndb": "SYNOCONNDB", "synoconndb": "SYNOCONNDB",
    ".synosysdb": "SYNOSYSDB", "synosysdb": "SYNOSYSDB",
    ".synosyslogdb": "SYNOSYSLOGDB", "synosyslogdb": "SYNOSYSLOGDB",
    ".synoaccountdb": "SYNOACCOUNTDB", "synoaccountdb": "SYNOACCOUNTDB",
}


def _syn_label(stem: str) -> str:
    return re.sub(r"[^A-Z0-9]+", "_", stem.upper()).strip("_") or "SYNO"


def synology_label(name: str) -> str | None:
    """CSV label for a Synology SQLite basename, or None if not a Synology DB.

    Known DBs map to a fixed label; .SYNODRIVE* / .SYNOPOSTGRES* families
    keep their full basename; any other .SYN*DB is generic. -wal/-shm/
    -journal sidecars are not DBs.
    """
    key = Path(name).name.lower()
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


def is_synology_db(name: str) -> bool:
    return synology_label(name) is not None


def synology_dbs(folder) -> list[Path]:
    """All Synology DB files under ``folder`` (sidecars excluded), sorted."""
    try:
        files = sorted((p for p in Path(folder).rglob("*") if p.is_file()),
                       key=lambda p: str(p).lower())
    except OSError:
        return []
    return [p for p in files if synology_label(p.name)]


def synology_table_names(db_path) -> list[str]:
    """User-table names in a SQLite DB, opened read-only; [] on any error."""
    try:
        uri = Path(db_path).expanduser().resolve().as_uri() + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True)
        try:
            return [r[0] for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' "
                "AND name NOT LIKE 'sqlite_%' ORDER BY name")]
        finally:
            conn.close()
    except Exception:
        return []


def synology_csv_name(label: str, table: str) -> str:
    """Enrichment CSV name; distinct from the Python dump's ``<label>_<table>.csv``."""
    safe = re.sub(r"[^A-Za-z0-9]+", "_", table).strip("_") or "table"
    return f"{label}_ez_{safe}.csv"


def _quote_ident(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def build_synology_sql_script(db_path, outdir, label: str) -> str | None:
    """DB Browser (-s) script dumping every user table of ``db_path`` to CSV.

    One ``.output``/``SELECT *`` pair per table, CSVs written under
    ``outdir`` as ``<label>_ez_<table>.csv``. Returns None when the DB
    cannot be opened or has no user tables, so the caller skips it
    instead of running an empty script.
    """
    tables = synology_table_names(db_path)
    if not tables:
        return None
    outdir = Path(outdir)
    lines = [".mode csv", ".headers on"]
    for table in tables:
        lines.append(f'.output "{outdir / synology_csv_name(label, table)}"')
        lines.append(f"SELECT * FROM {_quote_ident(table)};")
    lines.append(".output stdout")
    return "\n".join(lines) + "\n"


def _well_known_roots(tool: EzTool) -> list[Path]:
    roots: list[Path] = []
    for base in (r"C:\tools\ZimmermanTools", r"C:\Tools\ZimmermanTools",
                 r"C:\Program Files\ZimmermanTools", r"C:\Tools\EZ Tools",
                 r"C:\tools\EZ Tools", r"C:\KAPE\Modules\bin",
                 r"C:\Tools\KAPE\Modules\bin"):
        for flavor in ("net10", "net472", "net", ""):
            roots.append(Path(base, flavor, tool.name) if flavor
                         else Path(base, tool.name))
    return roots


def find_ez_tool(tool, ez_dir=None, override=None) -> Path | None:
    """Locate an EZ tool exe, mirroring ``find_recmd`` in ``ftp_windows.py``.

    Precedence: explicit ``override`` (a file, or a directory searched
    like ``ez_dir``) -> ``ez_dir`` -> ``~/Downloads`` -> well-known
    Windows install roots -> ``shutil.which``. ``tool`` may be an
    :class:`EzTool` or a registry name. Returns None when not found.
    """
    if isinstance(tool, str):
        tool = get_ez_tool(tool)
    if tool is None:
        return None
    if override:
        override_path = Path(override)
        if override_path.is_file():
            return override_path
        found = _search_dir(override_path, tool)
        if found:
            return found
    if ez_dir:
        found = _search_dir(Path(ez_dir), tool)
        if found:
            return found
    found = _search_dir(Path.home() / "Downloads", tool)
    if found:
        return found
    for root in _well_known_roots(tool):
        for exe in tool.exe_names:
            for candidate in (root / exe, root.parent / Path(exe).stem / exe):
                if candidate.is_file():
                    return candidate
    for exe in tool.exe_names:
        which = shutil.which(exe) or shutil.which(Path(exe).stem)
        if which:
            return Path(which)
    return None
