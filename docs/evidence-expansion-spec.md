# Evidence expansion — spec and fixture contract (R2)

> Status: **implemented (I1–I8, integrated in D1; D2 surfacing).** All 9
> kinds classify and plan per §1; stdlib parsers run on the Windows mill
> where §1.2 says `run`, and queued kinds write hash-only inventory /
> `queued_report` instead of parsed rows. Workbench: kind labels in
> `kind.ts`, stage rail labels, demo cases for all 9 kinds in
> `demo-cases.ts`, and expected CSV names surfaced via `artifacts.ts`
> (`rows: 0` in the demo — row counts are mill-only). No Hayabusa/RECmd/EZ
> runs on any new kind. Research: `docs/evidence-expansion-research.md` (R1).
> Baseline before this card: 14 evidence kinds + `unknown` (15 literals).

## 0. Hard rules (inherited, non-negotiable)

| Rule | Consequence |
|---|---|
| Python mill `public/ftp_5_0.py` is **stdlib only** | No tshark/scapy, Parquet, OLE/PST, crypto, or `docker` tooling on the Windows mill. Heavy stages queue to the Linux worker (`public/ftp_linux.py`). |
| Windows mill never runs Hayabusa / RECmd / EZ Tools on UAC or new non-Windows kinds | Every new kind: `json_csv`, `recmd`, `hayabusa`, `ez_tools` = `skip`. |
| Never extract or execute evidence | Hash in place. SQLite only via immutable read-only copy. Container layers are listed, never unpacked or run. Mailbox/mobile/database contents are never extracted to the extracted tree. |
| Output is `CSVOutput/<collection-name>/*.csv` | Folder key is the archive stem (collection-name), not hostname. Queued kinds write a `queued_report` (plan + flags), exactly like `disk_image`/`memory_image`. |
| Detection is magic-first, extension second | Shape markers (first 64 KiB) are the fallback. Extension-only hits carry a `*_probe_required` / `probe_required` flag. |
| No personal identifiers | Demo cross-host user is `cbravo` only; fixtures use RFC 5737 addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and fictional hosts. |
| `fixtures/classify-cases.json` is the TS+Python contract | Both `src/lib/ftp/conformance.test.ts` and `public/test_conformance.py` must pass against the same file. Fixture-expressible signals only: `head` (latin1 first bytes), `foot`, `tree` (text), `paths`, `flags`. Signals that need a real file (SQLite table probe, tar listing, gzip member) are specified here as implementation requirements and flagged `probe_required` in the fixture, not faked. |

## 1. Frozen names

### 1.1 CollectionKind (9 new, appended to `types.ts` / Python literals)

`network_pcap`, `network_flow`, `zeek`, `email_mailbox`,
`browser_artifacts`, `mobile_backup`, `identity_logs`, `container_image`,
`database`. Total: 23 evidence kinds + `unknown` = 24 literals.

### 1.2 StageId (9 new, one per kind)

| Kind | StageId | Windows mill | Linux worker |
|---|---|---|---|
| `network_pcap` | `pcap_summary` | `queued` (hash in place; never dissect) | stdlib header/block walk or tshark |
| `network_flow` | `network_logs` | `run` (I2: stdlib VPC/CSV/JSON) | binary NetFlow/IPFIX, Parquet |
| `zeek` | `network_logs` | `run` (I2: stdlib TSV/JSON) | — |
| `email_mailbox` | `email_parse` | `run` for .mbox/.eml (I3); binary PST/OST/EDB/MSG queued per-file | MSG/PST/OST/EDB |
| `browser_artifacts` | `browser_sqlite` | `run` (I4: read-only copy, allowlisted tables) | — |
| `mobile_backup` | `mobile_parse` | `queued` (hash-only inventory) | Manifest.db mapping / .ab listing |
| `identity_logs` | `identity_logs` | `run` (I6: stdlib JSON/JSONL/CSV) | Parquet exports |
| `container_image` | `container_inventory` | `queued` (list-only tar inventory) | inventory only (list tar members; no layer unpacking) |
| `database` | `database_dump` | `run` for SQLite (I8: schema-only); .sql dumps queued | row-content extraction |

### 1.3 Plan gating (frozen for all 9)

`extract`, `classify`, `digest` = `run` (classify/digest are not extraction).
The kind's own stage = `queued`. **Everything else = `skip`** — including
`json_csv`, `recmd`, `hayabusa`, `ez_tools`, `velo_unzip`, all UAC stages,
`cloud_jsonl`, `image_probe`, `sleuth_kit`, `volatility`, `plaso_timeline`,
`linux`. No new kind may fall through to the UAC `linux_common`/`linux_logs`
default branch. Future cards may promote a single stage from `queued` to
`run` on the mill only with a stdlib-only parser and a conformance case;
they must not change the `skip` set for Windows/UAC stages.

## 2. Detection contract

Precedence (both suites, in order):

1. **Velociraptor guard.** If the tree is a Velociraptor collection
   (`Results/*.json` or `collection.json`), new-kind magic/shape detection
   does **not** reclassify it. A SQLite `History` file inside a velo tree
   stays `velo_windows`. (Fixture: `velo-sqlite-inside.zip`.)
2. **Magic** (first bytes, beats extension), except ZIP-container signatures
   which stay extension-gated (existing rule).
3. **Specific shape / path pair**: Synology basename, iOS
   `Manifest.db`+`Info.plist`, browser basename + SQLite magic,
   `oci-layout`+`index.json`, Docker-save root `manifest.json`.
4. **Generic shape** (first 64 KiB): Zeek, VPC flow, EML/MBOX, identity
   JSON, SQL dump, generic SQLite → `database` fallback.
5. **Extension-only** fallback, flagged.

### 2.1 `network_pcap`

| Signal | Bytes |
|---|---|
| pcapng Section Header Block | `0A 0D 0D 0A` at 0, byte-order magic `1A 2B 3C 4D` at offset 8 |
| pcap microsecond, LE / BE | `D4 C3 B2 A1` / `A1 B2 C3 D4` |
| pcap nanosecond, LE / BE | `4D 3C B2 A1` / `A1 B2 3C 4D` |

Magic beats extension (`.bin` with pcapng magic → `network_pcap`).
Extension-only `.pcap`/`.pcapng` with no confirming magic →
`network_pcap` + `pcap_probe_required`. Never replay/inject; TLS payloads
are opaque metadata only.

CSV (future): `pcap_inventory.csv` —
`collection,source_file,sha256,format,endianness,timestamp_resolution,linktype,snaplen,section_count,packet_count_estimate,flags`;
worker `pcap_packets.csv` —
`collection,source_file,frame_number,timestamp,src_ip,dst_ip,src_port,dst_port,protocol,length,info` (no payload dump by default).

### 2.2 `network_flow`

| Signal | Detail |
|---|---|
| VPC Flow Logs (text) | First line is a flow record: version (`2`/`3`/`4`/`5`), account-id, interface-id, srcaddr, dstaddr, ports, protocol, packets, bytes, start, end, action (`ACCEPT`/`REJECT`), log-status. Field order is declared, not positional. Gzip member: first 64 KiB after decompress (implementation; fixture uses plain text). |
| IPFIX | First 2 bytes `00 0A` (extension-gated: `.ipfix`) |
| NetFlow v5 / v9 | First 2 bytes `00 05` / `00 09` (extension-gated: `.nfcapd`) |

Extension-only `.ipfix`/`.nfcapd` → `network_flow` + `probe_required`.
Binary decoding and Parquet are worker-only.

CSV: `flow_records.csv` —
`collection,source_file,sha256,flow_format,version,src_ip,dst_ip,src_port,dst_port,protocol,packets,bytes,start_epoch,end_epoch,action,log_status,interface_id,account_id,flags`.

### 2.3 `zeek`

TSV: `#separator` + `#fields` in first 64 KiB (fixture also carries
`#path`, `#types`). JSON: `"x-zeek"` key. Filename (`conn.log`, `dns.log`)
is corroboration only. Unset/empty fields map to empty string, never the
`-` / `(empty)` literals.

CSV: one per `#path`, e.g. `zeek_conn.csv` —
`collection,source_file,sha256,ts,uid,id.orig_h,id.orig_p,id.resp_h,id.resp_p,proto,service,duration,orig_bytes,resp_bytes,conn_state,flags`;
`zeek_dns.csv` adds `query,answers,TTLs` in place of the conn-only fields.

### 2.4 `email_mailbox`

| Format | Signal |
|---|---|
| EML | First line starts `From:` and head contains `Subject:` |
| MBOX | First line starts `From ` (mbox separator) |
| MSG | OLE magic `D0 CF 11 E0 A1 B1 1A E1` |
| PST (ANSI / Unicode) | `21 22 53 44 42 43 00 00` / `… 00 01` |
| OST | Same PST magic family |
| EDB | `F3 26 89 4E` |

Magic beats extension (`.bin` with PST magic → `email_mailbox`).
Extension-only `.pst`/`.ost`/`.msg`/`.edb` → `email_mailbox` +
`probe_required`. EML/MBOX parsing (future mill stage) uses stdlib `email`;
attachment bodies are hashed, never written. MSG/PST/OST/EDB queue to the
worker. **Encrypted PST/OST: flag `encrypted_mailbox`, never attempt
decryption or password guessing** (parser-stage flag; not fixture-detectable
from the header alone, so no fixture asserts it).

CSV: `email_headers.csv` —
`collection,source_file,sha256,format,message_id,from,to,cc,date,subject,attachment_count,flags`;
`email_attachments.csv` —
`collection,source_file,sha256,message_id,filename,content_type,size,sha256,flags`.

### 2.5 `browser_artifacts`

SQLite header `53 51 4C 69 74 65 20 66 6F 72 6D 61 74 20 33 00`
("SQLite format 3\0") **plus** basename `History` (Chromium) or
`places.sqlite` (Firefox). Header alone is insufficient. **Implementation
requirement (not fixture-expressible):** the parser must probe tables
(`urls`/`visits`/`downloads` or `moz_places`/`moz_historyvisits`) on an
immutable read-only copy and drop `probe_required` only when confirmed.
Fixture cases therefore carry `probe_required`. Never parse `Cookies`,
`Login Data`, `Web Data`, or `key4.db`.

CSV: `browser_history.csv` —
`collection,source_file,sha256,browser,url,title,visit_count,last_visit_utc,visit_utc,transition,flags`;
`browser_downloads.csv` —
`collection,source_file,sha256,browser,url,target_path,start_utc,end_utc,total_bytes,state,flags`.
Chromium epochs are WebKit microseconds since 1601; Firefox PRTime is
microseconds since 1970.

### 2.6 `mobile_backup`

| Platform | Signal |
|---|---|
| iOS | Path pair `Manifest.db` + `Info.plist` (fixture also `Manifest.plist`). `Manifest.db` SQLite magic is corroboration. |
| Android `.ab` | First line `ANDROID BACKUP`, then version, compression flag, encryption (`none` / `AES-256`) |

Android `AES-256` → `mobile_backup` + `encrypted_backup` (flag only, no
decryption). iOS `Manifest.plist` containing `IsEncrypted` + `<true/>` →
`mobile_backup` + `encrypted_backup`. Extension-only `.ab` with no header →
`mobile_backup` + `probe_required`. Never extract backup file contents;
inventory only. Encrypted iOS backups (keybag) are flag-only.

CSV: `mobile_backup_inventory.csv` —
`collection,source_file,sha256,platform,device_id,backup_date_utc,encrypted,file_id,domain,relative_path,size,last_modified_utc,flags`
(iOS) / `collection,source_file,sha256,platform,version,compression,encryption,package,path,size,flags`
(Android).

### 2.7 `identity_logs`

Shape markers in first 64 KiB (not magic):

| Provider | Required markers |
|---|---|
| Okta System Log | `"eventType"` + `"published"` + `"actor"` |
| Google Workspace | `"actor"` + `"events"` + `"time"` |
| Entra ID directory audit | `"initiatedBy"` + `"operationName"` |

Precedence: `identity_logs` wins over `cloud_azure` **only** when the
directory-audit shape (`initiatedBy`) is present. `operationName` + `caller`
alone stays `cloud_azure` (existing fixture `azure-activity.json`).
Exported files only — no live API acquisition.

CSV: `identity_events.csv` —
`collection,source_file,sha256,ts,actor,action,target,ip,result,source,detail`
(`source` is `okta`, `google_workspace`, or `entra`; `detail` is the
remaining record, secret-redacted and capped at 4 KiB).

### 2.8 `container_image`

| Layout | Signal |
|---|---|
| OCI layout | Path pair `oci-layout` + `index.json` (`"schemaVersion": 2`, `"manifests"`) |
| Docker save | Root `manifest.json` containing `"Config"` + `"RepoTags"` (fixture). Implementation additionally probes tar listings for `manifest.json`/`repositories`/`blobs/sha256/` — list only, no extraction. |

Never `docker load`, never run an image, never unpack layers on the mill.

CSV: `container_inventory.csv` (I7: Windows mill writes a list-only
inventory and queues; Linux worker re-runs it) —
`collection,source_file,sha256,layout,repo_tag,digest,media_type,platform_os,platform_arch,config_digest,layer_digest,layer_media_type,layer_size,created_utc,labels,flags`.
One row per layer (duplicate layer digests flagged `duplicate_layer`);
layer bytes are never read or extracted.

### 2.9 `database`

| Signal | Detail |
|---|---|
| SQLite | Header `SQLite format 3\0`, **fallback only**: Synology basename, browser basename, and iOS `Manifest.db` claim it first. Fixture cases carry `probe_required` (table probe is implementation-only). |
| SQL dump | First line `-- MySQL dump` / `-- PostgreSQL database dump`, or first non-empty line `CREATE TABLE` |

Schema inventory only on the mill; row content is worker/analyst-gated.
Never execute dump SQL. SQLCipher/encrypted databases: flag
`encrypted_database` and stop (parser-stage flag; not fixture-detectable).

CSV: `database_schema.csv` —
`collection,source_file,sha256,format,table_name,table_type,row_count,flags`;
`database_dump_schema.csv` —
`collection,source_file,sha256,dialect,table_name,column_count,flags`.

## 3. Quality flags (frozen vocabulary)

`pcap_probe_required`, `probe_required`, `encrypted_backup`,
`encrypted_mailbox`, `encrypted_database`, `encrypted_or_unparseable`.
`probe_required` = extension/magic hit without the confirming probe
(table probe, tar listing, header parse). `encrypted_*` = detected
encryption, stop and flag; never decrypt. Existing flags
(`image_probe_required`, `no_ash`, `no_shell`) are unchanged.

## 4. Fixture contract

New cases in `fixtures/classify-cases.json` (32 added, 63 total; all must pass in both suites):

| Case | Kind | Flags | Exercises |
|---|---|---|---|
| `capture.pcapng` | `network_pcap` | — | pcapng SHB + BOM at offset 8 |
| `capture-le.pcap` | `network_pcap` | — | pcap LE microsecond magic |
| `capture-be.pcap` | `network_pcap` | — | pcap BE microsecond magic |
| `capture-nano.pcap` | `network_pcap` | — | pcap LE nanosecond magic |
| `capture.bin` | `network_pcap` | — | magic beats extension |
| `capture-only.pcap` | `network_pcap` | `pcap_probe_required` | extension-only fallback |
| `vpc-flow.log` | `network_flow` | — | VPC v2 text shape |
| `vpc-flow-v5.log` | `network_flow` | — | custom-format v5 shape |
| `flow.ipfix` | `network_flow` | — | IPFIX `00 0A` |
| `conn.log` | `zeek` | — | `#separator` + `#fields` TSV |
| `conn.json` | `zeek` | — | `"x-zeek"` JSON |
| `message.eml` | `email_mailbox` | — | EML header shape |
| `mailbox.mbox` | `email_mailbox` | — | MBOX `From ` separator |
| `message.msg` | `email_mailbox` | — | OLE magic |
| `store.pst` | `email_mailbox` | — | PST ANSI magic |
| `store.bin` | `email_mailbox` | — | PST magic beats extension |
| `store.edb` | `email_mailbox` | — | EDB magic |
| `History` | `browser_artifacts` | `probe_required` | SQLite + Chromium basename |
| `places.sqlite` | `browser_artifacts` | `probe_required` | SQLite + Firefox basename |
| `ios-backup.zip` | `mobile_backup` | — | `Manifest.db`+`Info.plist` |
| `ios-backup-enc.zip` | `mobile_backup` | `encrypted_backup` | `IsEncrypted` true |
| `backup.ab` | `mobile_backup` | — | `ANDROID BACKUP` + `none` |
| `backup-enc.ab` | `mobile_backup` | `encrypted_backup` | `ANDROID BACKUP` + `AES-256` |
| `okta.jsonl` | `identity_logs` | — | Okta shape |
| `workspace.json` | `identity_logs` | — | Workspace shape |
| `entra-audit.json` | `identity_logs` | — | `initiatedBy` + `operationName` |
| `oci-layout.zip` | `container_image` | — | `oci-layout` + `index.json` |
| `docker-save.tar` | `container_image` | — | root `manifest.json` shape |
| `app.db` | `database` | `probe_required` | generic SQLite fallback |
| `dump.sql` | `database` | — | MySQL dump header |
| `velo-sqlite-inside.zip` | `velo_windows` | — | **negative**: SQLite inside velo must not reclassify |
| `plain.zip` | `unknown` | — | **negative**: plain zip stays unknown |
| `host10.raw` (existing) | `disk_image` | `image_probe_required` | **negative**: `.raw` ambiguity unchanged |

## 5. Demo-case expectations

Implemented (D2): one demo case per kind in `src/lib/ftp/demo-cases.ts`
(`pcap-01`, `flow-01`, `zeek-01`, `mail-01`, `browser-01`, `identity-01`,
`mobile-01`, `container-01`, `db-01`), using only `cbravo` and RFC 5737 /
`example.invalid` addresses. `runPipeline` shows `run` stages as success
in the demo preview (expected CSV names surfaced via `artifacts.ts`,
`rows: 0` — the demo has no parser) and queued stages as skipped with a
`*_queued` flag. Windows/UAC/EZ stages are skipped for every new kind.

## 6. Dropped / deferred (recorded here, not silently omitted)

All 9 proposed kinds are detectable safely at the **classification** level
(magic or shape, hash-in-place). None is dropped. Deferred to worker-only
cards, with the mill flagging and stopping: PST/OST/EDB parsing, pcap
dissection, binary NetFlow/IPFIX, Parquet exports, encrypted backups,
container layer unpacking/scanning, database row-content extraction.
Rejected outright (as in R1): live API acquisition, decryption/password
guessing, chip-off extraction, proprietary backup formats, TLS payload
decryption, browser credential stores, image execution, dump execution,
chat-app databases, Parquet on the Windows mill.

## 7. Verification (this card)

```
npx tsx --test src/lib/ftp/pipeline.test.ts src/lib/ftp/conformance.test.ts
npx tsc --noEmit
python3 -m py_compile public/ftp_5_0.py
python3 -m unittest discover -s public -p 'test_*.py'
```

Exact counts are reported in the task handoff. No commit/push (local-only).
