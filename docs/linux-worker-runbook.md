# Linux worker runbook (`public/ftp_linux.py`)

Tier 2 of the mill. The Windows mill (`ftp_5_0.py`) classifies
`disk_image` / `memory_image` collections, hashes them in place, and
queues them; this worker runs the Linux-native stages (Sleuth Kit,
Volatility 3, Plaso) inside a container and writes the same
`CSVOutput/<collection>/*.csv` + `.linux.COMPLETE` markers.

Stdlib only. No pip installs into the Windows mill — all forensic
tools live in the analysis container.

## Build

Build context is the repository root (the Dockerfile copies
`public/ftp_linux.py` into the image):

```sh
docker build -t cgl-analysis -f analysis/Dockerfile .
```

The build runs `ftp_linux.py --doctor` as a smoke check, so a broken
tool install fails the build. Pinned contents: see `analysis/README.md`
(Sleuth Kit 4.12.1, ewf-tools, afflib-tools, qemu-utils, plaso
20241006, bulk_extractor v2.1.0 source build, volatility3 2.28.2).

## Doctor

```sh
docker run --rm cgl-analysis python3 /opt/cgl/ftp_linux.py --doctor
```

Exit 0 and `"all_present": true` means all 12 doctor tools
(`fls`, `mmls`, `fsstat`, `icat`, `img_stat`, `ewfinfo`, `affinfo`,
`qemu-img`, `bulk_extractor`, `vol`, `psort`, `log2timeline`) are
present with a version string. Missing tools are reported by name;
the worker still runs the stages whose tools exist.

## Run

```sh
docker run --rm \
  -v /path/to/CSVOutput:/work/out:rw \
  -v /path/to/source:/work/src:ro \
  cgl-analysis python3 /opt/cgl/ftp_linux.py \
    --source /work/src --out /work/out
```

**The source mount is read-only (`:ro`) — do not drop it.** The
worker never writes to `--source`; extracted files go under
`--unzip` (default `<out>/unzip`), CSVs under `--out`.

Flags:

| Flag | Meaning |
|---|---|
| `--source` / `--out` | Collection source root / CSVOutput root. Or `source_root` / `output_root` in a `--config` JSON file. |
| `--config` | JSON config (also `unzip_root`, `bulk`, `do_plaso`). |
| `--unzip` | Extracted root for `icat` output (default `<out>/unzip`). |
| `--bulk` | Run `bulk_extractor` (slow; off by default). |
| `--plaso` / `--no-plaso` | Plaso timeline stage (default on). |
| `--doctor`, `--version`, `--verbose` | Checks / version / logging. |

A PID lock on `<out>/.ftp_linux.lock` blocks a second concurrent run;
a stale lock (dead owner) is taken over.

## Queued-marker flow

1. `ftp_5_0.py` classifies a loose disk/memory file, records its
   SHA-256, and writes `<out>/<collection>.COMPLETE` (handoff copy)
   or `<out>/<collection>/.COMPLETE` with `status == "queued"` and
   `plan.linux == "queued"`. The Windows mill does **not** extract
   disk/memory images.
2. The worker scans `--out` for queued markers (`find_queued`).
3. `disk_image` → `image_probe` + Sleuth Kit (`mmls`/`fsstat`/`fls`,
   `icat` allowlist only: `etc/passwd`, `etc/shadow`, `etc/group`,
   `var/log/{auth.log,secure,messages,syslog}`, shell histories,
   Windows hive paths, `$MFT`) + Plaso (`log2timeline` → `psort`).
   `memory_image` → Volatility 3: probe order `windows.info` →
   `linux.info` → `mac.info` (first success wins), then the pinned
   plugin set for that OS.
4. Results land in `CSVOutput/<collection>/` (`image_probe.csv`,
   `partitions.csv`, `filesystems.csv`, `fls.csv`,
   `tsk_extract_manifest.csv`, `plaso.csv`, `memory_probe.csv`,
   `vol_<plugin>.csv`, …) and `<collection>.linux.COMPLETE` is
   written. A second run finds nothing queued (`count: 0`).

`icat` destinations are built from `fls` output, which is
evidence-controlled: `_icat_dest` rejects any path with a `..`
segment or that resolves outside the collection's `tsk/` tree.

## Security

- No stage executes files found inside evidence. Tools are fixed
  binaries resolved from `PATH` (`run_tool`); image contents are
  only read, hashed, and parsed.
- `--source` is mounted read-only; originals are never modified.
- `icat` extracts only allowlisted paths, and only after the
  destination containment check above.
- Volatility symbol downloads are network operations — the worker
  does not download symbols; use a pre-populated symbol cache.

## Troubleshooting

- `count: 0` on a fresh run: the Windows mill has not queued
  anything yet (check for a `status: "queued"` marker in `--out`).
- Stage `failed` with a tool missing: re-run `--doctor`; rebuild
  the image if a tool is absent.
- Lock held: another `ftp_linux` run owns `<out>/.ftp_linux.lock`;
  wait for it, or remove the lock only if the owner PID is dead.
