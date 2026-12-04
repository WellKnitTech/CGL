# CGL appliance runbook (.1)

One Windows case VM. The mill is unattended; the dashboard is a loopback view
of its disk output. No in-app login — the OS logon is the gate.

## Install (operator, local Administrators)

1. Install Python 3 (py launcher) from python.org. No pip packages needed —
   the mill is stdlib-only (`tqdm`/`orjson`/`ijson` are optional speed-ups).
2. Create the folder layout (defaults; other roots go in `ftp50.json`):

   | Logical | Default |
   |---|---|
   | Incoming | `E:\data_ingest` |
   | Extracted | `E:\Results\Extracted\<collection-name>\` |
   | CSVs | `E:\Results\CSVOutput\<collection-name>\` |
   | Case DB | `E:\Results\ftp50.case.db` |

3. Copy **all of** `ftp_5_0.py`, **`ftp_windows.py`**, `cgl.cmd`, `cgl.ps1`,
   `cgl-open.ps1` into one folder (e.g. `C:\CGL`). Windows Velociraptor
   collections delegate to `ftp_windows.py` — the mill fails closed if it is
   missing.
4. Drop `ftp50.json` next to them (Mill tab → *Download ftp50.json*, or hand-write
   `source_root` / `unzip_root` / `output_root` / `case_db` / `analyst`).
5. Register the scheduled task, from an elevated PowerShell in that folder:

   ```powershell
   powershell -ExecutionPolicy Bypass -File cgl.ps1 -RegisterTask
   ```

   This creates **CGL Mill**: SYSTEM/Highest, every 30 minutes, IgnoreNew,
   no execution time limit, starts when available, battery-safe — and removes
   any leftover 4.9 `ForensicTriageParser` task. Plain `schtasks /Create`
   **cannot** express SYSTEM + IgnoreNew; use `cgl.ps1`.
6. Optional, per analyst seat: `powershell -File cgl.ps1 -RegisterProtocol`
   makes `cgl:` links open a CSV's folder in Explorer.

## Dashboard (analyst)

- Start it on the VM: `npm run appliance` — binds **127.0.0.1 only**. The
  dashboard is not exposed to the LAN; remote seats use RDP to the VM.
  (`npm run dev` binds 0.0.0.0 and is preview tooling, not the appliance path.)
- The server reads the mill's disk state. Point it at the mill roots with
  environment variables (operator-set, not editable from the browser):

  | Variable | Default | Meaning |
  |---|---|---|
  | `CGL_CASE_DB` | `E:\Results\ftp50.case.db` | mill SQLite — queue + run history |
  | `CGL_CSV_OUTPUT` | `E:\Results\CSVOutput` | CSV root — `logs\mill.log` tail lives under it |

- The **Queue** tab shows the real mill queue + `mill.log` run history; the
  demo preview section beneath it is in-browser only and says so.
- The **Worklist** sign-off is disk-backed: every mark is written to
  `ftp50.case.review.json` next to the case DB and stamped with the OS user.
  A second browser on the same VM sees the same states (30 s poll + refresh).
  Sign-off states: `pending | in_progress | finished | na` — **N/A requires a
  reason**, and the server rejects the write without one.
- Resetting review state = delete `ftp50.case.review.json` (it regenerates).

## Backup / export

Backup is copying the Results tree — nothing else holds product state:

```bat
robocopy E:\Results \\fileserver\casebackups\Results /MIR
```

Include at minimum `ftp50.case.db` (and its `.review.json` sidecar) plus
`CSVOutput`. That is a complete, portable copy of the case: CSVs analysts
review, per-collection `.COMPLETE` markers, and the mill log.

## Recovery

- **Mill wedged / "IgnoreNew" forever:** the PID lock is
  `<output_root>\.ftp.lock`; delete it only when no `python.exe`/`py.exe`
  mill process is actually running.
- **A collection's CSVs look stale:** reprocess moves the previous output to
  `CSVOutput\<collection-name>.pre-<UTC>\` before overwriting — compare
  against the `.pre-` folder, then re-drop the archive and let the task run.
- **Corrupt archive:** the collection stays in the queue with its failure
  status in `.COMPLETE` + the case DB + `mill.log`; fix or remove the archive
  and the next sweep recovers that collection. One bad collection never stops
  the sweep.
- **Dashboard shows "no case DB":** the mill has not completed a sweep yet, or
  `CGL_CASE_DB` points somewhere else on the server side.

## Operator hygiene (ACLs)

- Mill roots (`E:\data_ingest`, `E:\Results`) and tool binaries (7-Zip, RECmd,
  Hayabusa, Kroll batch) are **operator-only write**. Analysts need read on
  `E:\Results` to open CSVs — nothing more.
- The scheduled mill runs as **SYSTEM**. A SYSTEM process executing from an
  analyst-writable path is RCE: never let a non-admin write to `C:\CGL`, the
  tool folders, or anywhere the task's action/working directory points.
- The mill never downloads tools and never prompts: if Kroll/RECmd/Hayabusa is
  missing or fails its SHA-256 allow-list, that stage is skipped, logged, and
  the sweep continues.
- The dashboard binds loopback by default. Do not open it to the LAN without
  an explicit human decision (spec: remaining decision #2).
