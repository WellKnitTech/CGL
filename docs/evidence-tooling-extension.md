# Evidence tooling extension — design + implementation status

> Status: plan in `.hermes/plans/2026-12-23_034703-cgl-evidence-tooling.md` (Phase 0, PR 0). This doc is the design; the plan is the implementation sequence. Implementation status: see §5 below (updated 2026-12-23, version 5.1.0).

Originally scoping only, verified against `b1202b3` (Merge PR #9).
Mill host had no TSK/Volatility/Plaso installed — the Linux tier
below is a container, not a host assumption.

## 1. What CGL does today (verified)

| Area | Reality |
|---|---|
| Kinds | `velo_windows`, `uac_linux/macOS/unix/synology/esxi`, `unknown` — `src/lib/ftp/types.ts`, `public/ftp_5_0.py:classify` |
| Discovery | zip/tar/tar.gz/tgz/tar.bz2 or dirs, depth ≤4 — `discover()` |
| Extraction | zip/tar only, zip-slip safe. Disk/memory/cloud files are *not* handled and must not be extracted. |
| Velociraptor Windows | Handed to `public/ftp_windows.py`: 7-Zip/zipfile extract, JSON→CSV, RECmd+Kroll (SHA256 allow-list), Hayabusa v4 `dfir-timeline` (individual+bulk), `.COMPLETE` markers |
| UAC | Regex hits (`linux-logs.ts`), shell history, Synology `.SYNOCONNDB`/`.SYNOSYSDB` (+WAL copy, `logs` table only) |
| Tool config | Only 7-Zip, RECmd, Hayabusa, Kroll — `paths.ts`, `ftp_win/tools.py:find_*` pattern |
| Hard constraints | Windows lab VM, `py -3`, Python stdlib only in `ftp_5_0.py`; `--non-interactive` never downloads (AGENTS.md C6); outputs `CSVOutput/<collection-name>/*.csv` + SQLite case DB |

## 2. Tooling by evidence type

### 2.1 Full-disk images — Sleuth Kit first, Autopsy for analysts

- **Primary (mill): The Sleuth Kit 4.15** — `img_stat/mmls/fsstat/fls/istat/icat/tsk_recover`, `pytsk3` for the Linux worker. Autopsy 4.23 / TSK support raw, split raw, E01, VMDK, VHD/VHDX, AFF. QCOW2/DMG are *not* in that list.
- **E01/EWF:** `libewf`/`pyewf` + `ewfmount` (read-only, no raw conversion needed with `pyewf` random access).
- **VMDK/VHD(X)/QCOW2/VDI:** `qemu-img check` then `qemu-img convert -O raw` to a scratch copy, then TSK.
- **AFF/AFF4:** `afflib`/`affuse`. **Encrypted:** dislocker (BitLocker), `libfvde` (FileVault) — password/key-gated, never guessed.
- **Unallocated/carving:** `bulk_extractor`. **Timeline:** Plaso/dfVFS over the image.
- **NTFS deep dive:** TSK `icat` the $MFT/$LogFile out, then MFTECmd (EZ) — TSK for the filesystem, EZ for the artifact semantics.
- **Analyst GUI:** Autopsy (case management, hash sets, Plaso ingest) — *not* in the unattended mill.
- **Synology SHR volumes:** mdadm+LVM+Btrfs — TSK alone is insufficient; `guestfish`/read-only `btrfs` tooling, or image the drives and reassemble read-only.

### 2.2 Velociraptor triage collections

Three shapes, currently conflated as "JSON under `Results/`":

1. **Server export** — ZIP container, `Results/*.json`/`*.jsonl` + `collection.json`. Keep JSON→CSV (streaming for `.jsonl`), Hayabusa, RECmd.
2. **Offline collector container** — standard ZIP with collection metadata; use `velociraptor unzip` (not generic zip) and `Windows.Collectors.Remapping` / `Generic.Utils.DeadDiskRemapping` to re-run artifacts against the container without extracting.
3. **Triage/KapeFiles file drops** (`Windows.Triage.Targets`, `Windows.KapeFiles.Targets`) — raw hives, $MFT, .pf, .evtx, .lnk, Jump Lists. This is where the EZ suite earns its keep (see §2.6); `Windows.KapeFiles.Extract` unpacks them.

Memory artifacts inside a collection (`Windows.Memory.Dump`) → memory stage, not JSON→CSV.

### 2.3 UAC (Unix-like Artifacts Collector)

UAC = `uac-<host>-<os>-<YYYYMMDDhhmmss>.tar.gz`, `uac.log` header (OS/arch/tools), `[root]/` or `live_response/` layout, acquisition log with hashes.

- **Primary timeline: Plaso/log2timeline + `psort`** — the UAC docs' own recommended parser; handles auth/syslog/audit/journald binary, wtmp/utmpx, macOS ASL/`.logarchive`, BSM, `bodyfile.txt`. KEEP CGL's regex parsers as fast triage, but Plaso is the superset.
- **Alternative:** Dissect has a UAC loader (compressed or extracted). Arcsentry reads UAC in place (commercial).
- Verify acquisition-log hashes on ingest; upgrade from UAC's MD5/SHA-1 to SHA-256 in CGL's manifest.

### 2.4 Synology NAS

Current: only `.SYNOCONNDB`/`.SYNOSYSDB` (+WAL), `logs` table only; TS demo only parses CSV-ish text.

Extend to, in `var/log/synolog`: `.SYNOSYSLOGDB`, `.SYNOACCOUNTDB`, `.TFTPXFERDB`, rotated `synoconn.log.*`/`synosys.log.*`; Synology Drive `@synologydrive/@sync/log-db.sqlite`; `synoscgi`/messages. Use the existing SQLite-trio copy pattern for *every* DB, and `SQLECmd` maps (EZ) for known schemas. DSM 7 moved toward Postgres — `pg_dump` read-only export, do not open ports on the NAS. Full-disk Synology evidence goes through §2.1 (SHR/Btrfs caveat).

### 2.5 Memory dumps

- **Primary: Volatility 3** (2.29) — Windows/Linux/macOS, `windows.pslist/pstree/cmdline/dlllist/malfind/netscan/hashdump`, `linux.*` equivalents; JSON/CSV output; symbol tables (PDB→ISF, `dwarf2json` for Linux/macOS). Acquisition formats: raw, AFF4, crash dumps.
- **Triage complement: MemProcFS** (Windows/Linux, VFS view, fast orientation; AGPL) and Redline (commercial, deprecated path). Use MemProcFS to orient, Volatility 3 for defensible output.
- Acquisition only (not analysis): WinPmem/DumpIt (Windows), Magnet DumpIt/LiME (Linux, LiME unmaintained). Never run acquisition in the mill.
- Detection is ambiguous by extension (`.raw` = disk or memory) — probe with `vol -f img windows.info`/`linux.info` + size/magic, don't classify on extension alone.

### 2.6 EZ Tools (Eric Zimmerman) — top contender, Windows-only, .NET

Already integrated: **RECmd** (+Kroll batch, SHA256 allow-list). The suite (2026.11, .NET 10 recommended) is CLI CSV emitters — the same shape CGL already consumes. Gate each on artifact presence; do not run all on every collection:

| Tool | Artifact gate | Output |
|---|---|---|
| MFTECmd | `$MFT`, `$LogFile`, `$J` | `MFTECmd.csv` |
| PECmd | `*.pf` | `PECmd.csv` |
| LECmd | `*.lnk` | `LECmd.csv` |
| JLECmd | `*Destinations-ms` | `JLECmd.csv` |
| EvtxECmd | `*.evtx` | standardized CSV/JSON (complement Hayabusa Sigma, don't duplicate blindly) |
| AmcacheParser / AppCompatCacheParser | `Amcache.hve`, ShimCache hive | execution inventory |
| SBECmd, RBCmd, SrumECmd, WxTCmd | ShellBags, Recycle Bin, SRUDB, WMI | user/network activity |
| SQLECmd | any SQLite (Synology, browsers) | mapped CSV |
| RLA | dirty registry hives (replay .LOG1/.LOG2 before RECmd) | repaired hive copy |

Install via pinned `Get-ZimmermanTools` (.NET 10), verify signatures/hashes like Kroll, never download in `--non-interactive`. KAPE ships these as `.mkape` modules — either hand-roll (current CGL style) or adopt KAPE module runs for file collections; pick one, don't do both.

### 2.7 Cloud logs (AWS / Azure / GCP / M365)

Offline-first: parse exported JSON/JSONL/gzip/CSV, verify integrity, no live credentials in the unattended mill.

- **Primary timeline: Plaso `jsonl` plugins** — `aws_cloudtrail_log`, `azure_activity_log`, `azure_application_gateway_access_log`, `gcp_log`, `microsoft_audit_log` (M365). This is the single biggest coverage win for "every type of evidence".
- **Custom stdlib parsers (Plaso has no plugin):** Entra ID sign-in + directory audit logs; AWS S3 data events, GuardDuty findings, VPC Flow Logs; Azure Defender/Log Analytics exports. Detect by shape: CloudTrail `Records` envelope, Azure `operationName`/`caller`, GCP `protoPayload`.
- **Integrity:** CloudTrail digest-file validation, S3 checksums, export manifest (account, region, time window, exporter) in the case DB.
- **Live acquisition (operator-run, read-only):** `aws`/`az`/`gcloud` CLIs — keep out of the SYSTEM task; export → drop into `data_ingest` → mill parses.
- **Viewing:** Timesketch (Plaso super-timeline) / Timeline Explorer for analysts, not the mill.

## 3. Where to extend CGL

### 3.1 New kinds (additive, keep existing names)

`disk_image`, `memory_dump`, `cloud_logs` (subkinds `aws|azure|gcp|m365`), and split `velo_windows` → `velo_server` (JSON) vs `velo_files` (KapeFiles/Triage drops) internally while keeping the old kind as an alias for existing fixtures.

### 3.2 New stages

`image_probe`, `tsk_fls`, `tsk_extract`, `bulk_extractor`, `volatility3`, `memprocfs` (optional), `plaso_timeline`, `cloud_jsonl`, `ez_mft`, `ez_prefetch`, `ez_lnk`, `ez_jump`, `ez_evtx`, `velo_unzip`, `velo_remap`, plus generalized `synology_sqlite`/`synology_drive`/`synology_postgres`.

### 3.3 Files to touch (mirrored TS + Python, per AGENTS.md)

- `src/lib/ftp/types.ts` — kinds, stages, row types (probe result, memory process, cloud event).
- `src/lib/ftp/classify.ts` + `public/ftp_5_0.py:classify` — **magic-byte/shape detection first** (E01 `EVF`, AFF, `Records`, `protoPayload`, Volatility probe), extension second.
- `src/lib/ftp/plan.ts` + `plan_stages()` — stage gating.
- `public/ftp_5_0.py:discover` + `extract_archive` — **never extract disk/memory images**; hash in place, stage read-only. Currently only zip/tar are discovered.
- New: `src/lib/ftp/{disk-images,memory,cloud-logs,ez-tools}.ts` + `public/ftp_linux.py` (Linux worker) and `public/ftp_win/ez.py` (EZ registry generalizing `find_*`).
- `src/lib/ftp/paths.ts` + `--doctor` — tool paths for TSK/Vol/Plaso/EZ tools; `MillPaths` today has only 7-Zip/RECmd/Hayabusa/Kroll.
- `fixtures/classify-cases.json`, `pipeline.test.ts`, `public/test_*.py` — conformance for both implementations.

### 3.4 Architecture: two tiers

The mill is Windows + stdlib-only; TSK/Volatility/Plaso/EWF/qemu-img are Linux-native. Do not pip-install them into the Windows mill.

- **Tier 1 (Windows mill, existing):** ingest, classify, dispatch, EZ Tools, Hayabusa, RECmd, UAC text/SQLite.
- **Tier 2 (Linux worker, new):** Podman/SIFT-style container with TSK, `pytsk3`, `pyewf`, `qemu-img`, Volatility 3, Plaso. Receives hashed copies, writes the *same* `CSVOutput/<collection>/*.csv` + case DB + `.COMPLETE` markers (with tool versions), idempotent like Tier 1.

### 3.5 Phasing

- **P0 — Safe detection:** new kinds, magic/shape classify, no-extract rule, quality flags, conformance tests. No new tools.
- **P1 — EZ suite on Windows:** highest ROI, same OS, same CSV shape, same Kroll-style gating/verification. MFTECmd, PECmd, LECmd, JLECmd, EvtxECmd first.
- **P2 — Linux worker:** `disk_image` (TSK+libewf+qemu-img), then `memory_dump` (Volatility 3), then `plaso_timeline`.
- **P3 — Synology:** all synolog DBs, Drive DB, Postgres export.
- **P4 — Velociraptor remap + cloud:** `velo_unzip`/`velo_remap`, `cloud_logs` via Plaso jsonl + custom Entra/GCP parsers, super-timeline export.

## 4. Safety rules carried over

Read-only mounts/copies, SHA-256 originals before analysis, never execute recovered files, never mount evidence read-write, Volatility symbol downloads are network — cache/offline-gate them, cloud credentials stay server-side (existing Settings pattern) and out of the mill config, redact secrets in cloud/Entra exports.

## 5. Implementation status (2026-12-23, version 5.1.0)

| Phase | Status | Where / evidence |
|---|---|---|
| P0 — Safe detection | Done | Kinds `disk_image`, `memory_image`, `cloud_aws/azure/gcp/m365`, `velo_files`, `velo_offline` in `src/lib/ftp/types.ts` + `classify.ts` + `public/ftp_5_0.py`; magic/shape-first detection; disk/memory never extracted, queued for the Linux worker; `fixtures/classify-cases.json` conformance in both suites. |
| P1 — EZ suite on Windows | Done (registry subset, SHA256-pinned) | `public/ftp_win/ez.py` (MFTECmd, PECmd, LECmd, RBCmd, JLECmd, AmcacheParser, SBECmd, SrumECmd, DB Browser), `run_ez_tools` in `ftp_windows.py`, `--ez`/`--ez-tools-dir`. Not included: EvtxECmd, SQLECmd, WxTCmd, RLA (see `docs/ez-tools.md`). EZ exes are verified against `ez-sha256-allowlist.json` before execution, fail closed like Kroll (unlisted/tampered/missing allow-list = flagged refusal, never executed); verified digests recorded in `<Tool>.COMPLETE` markers. |
| P2 — Linux worker | Done, fake-tool verified | `public/ftp_linux.py` + `analysis/Dockerfile` (pinned tools, `--doctor` smoke check): `image_probe`, Sleuth Kit `mmls`/`fsstat`/`fls` + `icat` allowlist with destination containment, Plaso, Volatility 3 (probe order windows→linux→mac, pinned plugin sets), queued-marker flow, PID lock. Real ext4 smoke not run (no container runtime in the verification environment). |
| P3 — Synology | Done (SQLite) | All-table dump in `ftp_5_0.py:dump_synology_csv` (any `.SYN*DB`, per-source DB+WAL+SHM copy, read-only); TS parser generalized (`synology.ts`); EZ enrichment via DB Browser (`ez.py`, `run_synology_ez_enrichment`). Not done: Drive `@sync` DB, Postgres export. |
| P4 — Cloud + workbench | Done (parsers + velo_unzip) | `cloud_detect` (first 64 KiB, gzip first-member only) + `parse_cloud` → `cloud_events.csv` (normalized schema, 4 KiB `detail` cap); workbench demos `cloud-01`/`disk-01`/`mem-01`. `velo_unzip` implemented: `unzip_velo_offline` in `public/ftp_5_0.py` uses `velociraptor unzip --dump_dir` (path remap) when a Velociraptor exe is present, otherwise a flagged zipfile fallback (`velo_unzip_fallback` / `remap_not_run`). Not done: Plaso cloud jsonl ingestion, super-timeline export. |
| P5 — Hardening/docs | This sweep | `docs/linux-worker-runbook.md`, `docs/ez-tools.md`, AGENTS.md routing, this table, VERSION 5.1.0 (minor for P1/P2). Security invariants: no stage executes evidence files; worker `--source` mounted read-only; `icat` destination containment test. |
| P6 — Evidence expansion (I1–I8, D1/D2) | Done, stdlib-only | 9 kinds: `network_pcap` (hash in place, queued), `network_flow` + `zeek` → `network_flows.csv` / `zeek_<path>.csv`, `email_mailbox` (.mbox/.eml → `email_messages.csv` / `email_attachments.csv`; PST/OST/EDB/MSG queued per-file), `browser_artifacts` (read-only SQLite copy, allowlisted tables → `browser_*.csv`), `mobile_backup` (hash-only `mobile_backup_inventory.csv`, queued), `identity_logs` (Okta/Google/Entra → `identity_events.csv`), `container_image` (list-only tar → `container_inventory.csv`, queued), `database` (SQLite schema-only → `database_tables.csv`; `.sql` queued). No Hayabusa/RECmd/EZ on any new kind. Workbench: `kind.ts` labels, stage-rail labels, 9 demo cases, `artifacts.ts` CSV surfacing (`rows: 0` in demo). Limitations: no pcap dissection, binary NetFlow/IPFIX, Parquet, PST/OST/EDB/MSG parsing, encrypted backups, container layer unpacking, or database row content — all queued/deferred per `docs/evidence-expansion-spec.md` §6. |

Open follow-ups (not blockers): real ext4 image smoke in a container
environment; EvtxECmd/SQLECmd if a gap
appears; Synology Drive/Postgres; Plaso cloud jsonl ingestion; super-timeline export.
