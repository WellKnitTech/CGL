# CGL — Collection Grind Ledger

Unattended mill and workbench for Velociraptor **Windows** collections and **UAC** trees (Linux, macOS, Unix, Synology, ESXi).

The mill **runs on Windows lab VMs** (`py -3` / `cgl.cmd`). Collections can be Linux. Hayabusa only runs on Velociraptor Windows drops.

**Coding agents:** read [AGENTS.md](./AGENTS.md) first. Ignore `.grok/` (Grok sandbox metadata, not product code).

## Paths

| Path | Role |
|---|---|
| Collections | Incoming archives (`E:\data_ingest`) |
| Extracted | Raw unpacked tree |
| CSVOutput | Parsed output analysts review (`E:\Results\CSVOutput\<collection-name>\*.csv`; folder key is the collection-name, not the hostname) |
| Case DB | Shared SQLite + JSON sidecar (worklist, inventory, assignments) |

## Dev (Linux / macOS / Windows)

```bash
git clone https://github.com/WellKnitTech/CGL.git
cd CGL
npm install
npx tsx --test src/lib/ftp/pipeline.test.ts
python3 -m py_compile public/ftp_5_0.py
npm run dev
```

## Windows lab

```bat
py -3 public\ftp_5_0.py --source E:\data_ingest --unzip E:\Results\Extracted --out E:\Results\CSVOutput --db E:\Results\ftp50.case.db --analyst AA --non-interactive
```

Or copy the `public` folder to the lab share and run `public\cgl.cmd`.

```powershell
powershell -File public\cgl.ps1 -RegisterTask        # run PowerShell as Administrator; SYSTEM task, 30-min IgnoreNew sweep
powershell -File public\cgl.ps1 -RegisterProtocol    # cgl: links open CSVOutput in Explorer
```

Python 3.10+. Stdlib is enough. Optional for large Velociraptor JSON: `pip install -r requirements.txt` (`tqdm`, `orjson`, `ijson`).

Full appliance setup — folder layout, `ftp_windows.py` copy, scheduled task, loopback dashboard (`npm run appliance`), disk-backed sign-off, backup (copy `E:\Results`), recovery, and operator ACL notes — is in [the appliance runbook](./docs/appliance-runbook.md).

Windows Velociraptor collections use the **v4.9** mill (`ftp_windows.py`): JSON→CSV, RECmd + Kroll_Batch.reb, Hayabusa v4 dfir-timeline (per-collection as extract finishes, then bulk), `.COMPLETE` markers, chain-of-custody inventory. UAC (Linux/macOS/Synology/ESXi) uses the 5.0 parsers. Hayabusa is never run on UAC.

## Mill auto-selects stages

- Velociraptor Windows → JSON→CSV, RECmd, Hayabusa
- Synology UAC → `.SYNOCONNDB` / `.SYNOSYSDB` (+ WAL) → CSV, ash/bash history, Linux IR logs
- ESXi UAC → hostd / shell / vmkernel signals
- Linux / macOS / Unix UAC → auth, syslog, audit, nginx, history (including `.ash_history`)

## Team

Initials only (2 or 3 letters, e.g. `AA` / `AAM`) — no IAM. Case lead is locked until they **Pass** it. **Lead is out** is a logged takeover (PTO / sick / unreachable). Lead sees the full worklist; analysts see their pile. Worklist links open parsed files under CSVOutput.

Per-CSV sign-off is disk-backed (.1): `pending | in_progress | finished | na`, NA requires a reason, and every mark is stamped with the OS user. State lives in `ftp50.case.review.json` next to the case DB, so it survives refreshes and crosses browsers on the same VM. The Queue tab reads the real mill (case DB + `mill.log`) and labels the in-browser demo preview as such.

## Workbench

React workbench in `src/` (demo collections + live mill command). Engine in `src/lib/ftp/`. Portable mill in `public/ftp_5_0.py`. Optional DFIR-IRIS case context and explicit metadata actions are documented in [the IRIS prototype guide](./docs/iris-case-workspace.md).

### Settings (GUI)

The **Settings** tab configures connections and credentials without touching env files:

- **DFIR-IRIS** — base URL, case ID, API key (values here override `CGL_IRIS_BASE_URL` / `CGL_IRIS_CASE_ID` / `CGL_IRIS_API_KEY`, which remain the fallback).
- **Enrichment** — VirusTotal API key, MISP URL + auth key.
- **Model providers** — a provider registry: Anthropic (Claude), OpenAI, Azure AI Foundry, Nous Research, DeepSeek, Groq, local Ollama, and any custom OpenAI-compatible endpoint. Each entry has an optional base-URL override, an API key, and an enabled flag.

Secrets are stored server-side in a single JSON file (mode 0600, atomic writes) and are **never returned to the browser** — the UI only shows `set` / `not set` badges and write-only inputs. Default location is `$XDG_DATA_HOME/cgl/settings.json` (`~/.local/share/cgl/settings.json`); override with `CGL_SETTINGS_PATH`. Mill paths remain per-browser in the Mill tab.

## License

MIT. See [LICENSE](./LICENSE).
