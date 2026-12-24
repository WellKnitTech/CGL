# CGL analysis container

Debian trixie image with the forensic tools the Linux worker
(`public/ftp_linux.py`) needs for disk/memory image stages. The mill
itself stays stdlib-only; tools run inside this container.

## Build

```sh
docker build -t cgl-analysis -f analysis/Dockerfile .
```

The build context is the repository root (the Dockerfile copies
`public/ftp_linux.py` into the image), so `docker build ... analysis/`
alone is not the right invocation.

## Verify

```sh
docker run --rm cgl-analysis python3 /opt/cgl/ftp_linux.py --doctor
# exit 0 and "all_present": true — every tool present
docker run --rm cgl-analysis python3 /opt/cgl/ftp_linux.py --version
```

The build also runs `--doctor` as a smoke check, so a broken tool
install fails the build.

## Ext4 smoke test

CI (`analysis-container` job) regenerates a tiny partitioned ext4
image with `analysis/make_ext4_smoke_fixture.py` (e2fsprogs only, no
loop mount), queues it, and runs the real `ftp_linux.py` disk stage
inside the built container. `analysis/check_ext4_smoke.py` then
asserts the Sleuth Kit contract: marker `status: ok` with
`stages.sleuth_kit: success`, planted rows in `fls.csv`, an ext entry
in `filesystems.csv`, and byte-identical icat output for the
allowlisted files. Plaso runs but its outcome is not asserted — it is
independent of TSK status. The image is never committed.

## Contents (pinned)

| Tool | Source | Version |
|---|---|---|
| Sleuth Kit (`fls`, `mmls`, `fsstat`, `icat`, `img_stat`) | apt | 4.12.1+dfsg-3 |
| `ewfinfo` (ewf-tools) | apt | 20140816-1+b1 |
| `affinfo` (afflib-tools) | apt | 3.7.21-1 |
| `qemu-img` (qemu-utils) | apt | 1:10.0.13+ds-0+deb13u1 |
| `psort`, `log2timeline` (plaso) | apt | 20241006-3 |
| `bulk_extractor` | source build, simsong/bulk_extractor | v2.1.0 |
| `vol` (volatility3) | pip | 2.28.2 |

`bulk_extractor` and `volatility3` have no Debian trixie package, hence
the source build / pip pin. Build dependencies are purged after the
bulk_extractor build; runtime libraries remain.

## Use

```sh
docker run --rm -v /path/to/CSVOutput:/work/out:rw -v /path/to/source:/work/src:ro \
  cgl-analysis python3 /opt/cgl/ftp_linux.py --source /work/src --out /work/out
```

`ftp_linux.py` scans `--out` for queued markers written by
`ftp_5_0.py` (`<collection>.COMPLETE` with `status=queued`,
`plan.linux=queued`) and takes a PID lock on `--out`. See
`docs/linux-worker-runbook.md` for the full runbook (stages,
flags, security).
