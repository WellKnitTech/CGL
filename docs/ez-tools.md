# EZ Tools (Eric Zimmerman) — install, pinning, flags

Registry: `public/ftp_win/ez.py` (describes tools only — it never
downloads or executes anything). Runner: `run_ez_tools` /
`run_synology_ez_enrichment` in `public/ftp_windows.py`, run on the
Windows mill for `velo_windows` / `velo_files` / `velo_offline`
collections, before Hayabusa. Each tool is gated on artifact
presence; a missing exe sets a `<Tool>_missing` flag, no matching
artifact is a silent skip.

## Install

Install the suite with the upstream pinned installer
(`Get-ZimmermanTools`, .NET 10 recommended; AmcacheParser is
.NET 10 only, the other EZ CLI tools also ship .NET Framework 4.7.2
builds). DB Browser for SQLite is a separate download (not .NET).
Put the exes in one directory and point the mill at it:

```bat
py -3 ftp_windows.py --ez --ez-tools-dir C:\Tools\ZimmermanTools ...
```

Config equivalents: `ez_tools_dir` / `ez_dir` in the mill config,
`do_ez` to enable without `--ez`. Without `--ez`/`do_ez`, the stage
auto-enables only if at least one registered exe is found.

Discovery order (`find_ez_tool`): explicit override → `ez_dir` →
`~/Downloads` → well-known roots (`C:\tools\ZimmermanTools`,
`C:\Program Files\ZimmermanTools`, `C:\KAPE\Modules\bin`, …) →
`PATH`. Layouts with `net10`/`net472` subfolders are searched.

## SHA256 pinning — fail closed

EZ exes are SHA256-pinned before any invocation, mirroring the Kroll
pattern (`verify_kroll_sha256` in `ftp_win/tools.py`). The pin set is a
JSON allow-list, `ez-sha256-allowlist.json`, in the tools directory
(`ez_dir`), or at `config["ez_sha256_allowlist"]` / the
`allowlist_path` argument. Format — exe basename (case-insensitive) to
one hex digest or a list of allowed digests (e.g. net10 + net472 builds):

```json
{ "MFTECmd.exe": ["<sha256>", "<sha256>"], "PECmd.exe": ["<sha256>"] }
```

`run_ez_tools` / `run_synology_ez_enrichment` verify the located exe
against the allow-list before running it. A missing, unreadable, or
malformed allow-list, an exe with no entry, or a digest not in the entry
refuses that tool — it is skipped, never executed, and flagged
`<Tool>_sha256_allowlist_missing` or `<Tool>_sha256_mismatch` (recorded
in the run's flags and the tool's result entry). Verified digests are
recorded in each `<Tool>.COMPLETE` marker as `sha256` and returned as
`ez_sha256` in the run result, alongside `kroll_sha256` on RECmd
markers.

- The mill never downloads EZ Tools. `--non-interactive` never
  downloads anything; a missing exe is a flag, not a fetch.
- Pin every installed exe yourself (e.g. `Get-FileHash`) and re-pin
  after any reinstall or suite upgrade — an unpinned exe is refused,
  by design.

## Registry (as of the 2026.11 suite; flags re-verified 2026-12-23)

`argv` templates use `{input}`, `{outdir}`, `{output_name}` (only
where `--csvf` was verified), `{sql}` (DB Browser). Re-verify
against upstream READMEs before changing `argv` — EZ CLIs change
between releases.

| Tool | Gates on | argv shape | Output |
|---|---|---|---|
| MFTECmd | `$MFT`, `$J`, `$LogFile`, `$Boot`, `$SDS` | `-f {input} --csv {outdir} --csvf {output_name}` | `MFTECmd.csv` |
| PECmd | `*.pf` | same | `PECmd.csv` |
| LECmd | `*.lnk` | same | `LECmd.csv` |
| RBCmd | `$I*`, `*.xml` | same | `RBCmd.csv` |
| JLECmd | `*Destinations-ms` | same | `JLECmd.csv` |
| AmcacheParser | `Amcache.hve`, `Amcache.hiv`, `Inventory*.db` | same (.NET 10 only) | `AmcacheParser.csv` |
| ShellBagsExplorer (SBECmd) | `NTUSER.DAT`, `UsrClass.dat` | `-d {input} --csv {outdir} --dedupe` (no `--csvf`) | generated `*.csv` in staging |
| SrumECmd | `SRUDB.dat` | `-f {input} --csv {outdir}` (no `--csvf`; `-r` SOFTWARE hive optional, omitted) | generated `*.csv` in staging |
| DB Browser | `*.db`, `*.sqlite*`, `*.db3` | `-R -q -s {sql} {input}` (read-only, quit after script) | per SQL script |

Not in the registry: EvtxECmd (Hayabusa covers `.evtx`; add only
if a Sigma gap appears), SQLECmd, WxTCmd, RLA. ShellBagsExplorer
the GUI is not used — SBECmd is its CLI equivalent.

## Output and markers

Canonical CSVs go to `CSVOutput/<collection>/<Tool>.csv` with a
per-tool `<Tool>.COMPLETE` marker; the tool's original CSV stays
in `<extract>/<collection>/_ez/<tool>/`. Completed stages are
skipped on re-run unless `--force-reprocess`.

DB Browser has no CSV-export flag, so it runs a caller-supplied
SQL script. Generic `.db` handling requires `config["ez_sql"]`;
without it DB Browser is skipped. The exception is Synology
enrichment: when `.SYN*DB` files are present (label parity with
`ftp_5_0.synology_label`, `-wal`/`-shm`/`-journal` sidecars
excluded), the runner generates a per-DB script dumping every user
table to `CSVOutput/<collection>/<label>_ez_<table>.csv`, with
`DB Browser-<label>.COMPLETE` markers and originals under
`_ez/DB Browser/<label>/`. This is enrichment only — the Python
all-table dump in `ftp_5_0.dump_synology_csv` remains the path
for Synology UAC collections.
