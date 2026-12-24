import { catalogArtifacts, ezMatches } from "./artifacts";
import { classifyCollection } from "./classify";
import { buildDigest } from "./digest";
import { buildHostAsset } from "./inventory";
import { parseEsxi, parseHistory, parseLinuxLogs } from "./linux-logs";
import { idleStages, planStages } from "./plan";
import { archiveStem } from "./paths";
import { parseSynology } from "./synology";
import type { DemoCase, FileNode, PipelineResult, StageId, StageStatus } from "./types";

export { idleStages };

function treeFiles(tree: Record<string, string>): FileNode[] {
  return Object.entries(tree).map(([path, body]) => ({
    path,
    bytes: body.length,
    hidden: path.split("/").pop()?.startsWith(".") ?? false,
    kind: "file" as const,
  }));
}

export function peekKind(cas: DemoCase) {
  return classifyCollection(treeFiles(cas.tree), cas.archiveName, cas.tree).kind;
}

/** Demo mirror of public/ftp_5_0.py parse_cloud (JSON/JSONL only): count
 *  records that carry the kind's shape markers and collect actors. Success
 *  requires >=1 valid record — no fabricated cloud_events rows. */
function parseCloudDemo(tree: Record<string, string>, kind: string): { rows: number; actors: string[] } {
  const valid = (rec: Record<string, unknown>): boolean => {
    if (kind === "cloud_aws") return typeof rec.eventSource === "string" && typeof rec.eventName === "string";
    if (kind === "cloud_gcp") return "protoPayload" in rec;
    if (kind === "cloud_azure") return ("operationName" in rec && "caller" in rec) || ("userPrincipalName" in rec && "appId" in rec);
    if (kind === "cloud_m365") return "Operation" in rec && ("UserId" in rec || "ClientIP" in rec);
    return false;
  };
  const actorOf = (rec: Record<string, unknown>): string => {
    const uid = rec.userIdentity as Record<string, unknown> | undefined;
    const pp = rec.protoPayload as Record<string, unknown> | undefined;
    const auth = pp?.authenticationInfo as Record<string, unknown> | undefined;
    return String(uid?.userName || auth?.principalEmail || pp?.actor || rec.caller || rec.userPrincipalName || rec.UserId || "");
  };
  let rows = 0;
  const actors: string[] = [];
  const consider = (rec: unknown) => {
    if (!rec || typeof rec !== "object" || Array.isArray(rec)) return;
    const r = rec as Record<string, unknown>;
    if (!valid(r)) return;
    rows++;
    const a = actorOf(r);
    if (a) actors.push(a);
  };
  for (const [path, body] of Object.entries(tree)) {
    if (!/\.(json|jsonl)$/i.test(path)) continue;
    for (const line of body.split(/\r?\n/)) {
      const t = line.trim();
      if (!t) continue;
      try {
        const parsed = JSON.parse(t);
        if (Array.isArray(parsed)) parsed.forEach(consider);
        else if (parsed && typeof parsed === "object" && Array.isArray((parsed as Record<string, unknown>).Records)) {
          ((parsed as Record<string, unknown>).Records as unknown[]).forEach(consider);
        } else consider(parsed);
      } catch { /* malformed line: not a record */ }
    }
  }
  return { rows, actors };
}

export function runPipeline(cas: DemoCase): PipelineResult {
  const files = treeFiles(cas.tree);
  const { kind, flags } = classifyCollection(files, cas.archiveName, cas.tree);
  const plan = planStages(kind);
  const stages: Record<StageId, StageStatus> = idleStages();
  stages.extract = "success";
  stages.classify = "success";
  // ponytail: .1 C1 — collection-name (archive stem) keys the output folders; host stays metadata
  const collection = archiveStem(cas.archiveName);

  const syn = plan.synology_sqlite === "run" ? parseSynology(cas.tree, flags) : { conn: [], sys: [], syn: [], flags };
  if (plan.synology_sqlite === "run") stages.synology_sqlite = "success";
  else stages.synology_sqlite = "skipped";

  const history = plan.linux_common === "run" ? parseHistory(cas.tree, "") : [];
  stages.linux_common = plan.linux_common === "run" ? "success" : "skipped";

  const linux = plan.linux_logs === "run" ? parseLinuxLogs(cas.tree) : [];
  stages.linux_logs = plan.linux_logs === "run" ? "success" : "skipped";

  const esxi = plan.esxi_logs === "run" ? parseEsxi(cas.tree) : [];
  stages.esxi_logs = plan.esxi_logs === "run" ? "success" : "skipped";

  const jsonCsvFiles =
    plan.json_csv === "run"
      ? files.filter((f) => f.path.toLowerCase().endsWith(".json") && f.path.toLowerCase().includes("result")).length
      : 0;
  stages.json_csv = plan.json_csv === "run" ? (jsonCsvFiles ? "success" : "failed") : "skipped";
  const recmdNote = plan.recmd === "run" ? "Kroll_Batch auto-selected (unattended)." : "";
  const hayabusa = plan.hayabusa === "run" && jsonCsvFiles
    ? [{ rule: "Hayabusa findings (demo: one per Results/*.json file)", level: "info", count: jsonCsvFiles, technique: "" }]
    : [];
  stages.hayabusa = plan.hayabusa === "run" ? (jsonCsvFiles ? "success" : "failed") : "skipped";
  stages.recmd = plan.recmd === "run" ? "success" : "skipped";
  // EZ Tools (demo): mirror the Python runner, which runs EZ on extracted
  // Windows collections when a matching artifact exists. Success only when
  // a real input file matches a tool; otherwise skipped — never fabricate
  // rows/artifacts. DB Browser is excluded: the runner skips it without a
  // configured SQL script. plan.ez_tools === "run" (velo_files/offline)
  // and velo_windows both qualify; UAC kinds never do.
  const ezToolsRun = plan.ez_tools === "run" || kind === "velo_windows";
  const ezHits = ezToolsRun
    ? ezMatches(files).filter((t) => t.name !== "DB Browser")
    : [];
  stages.ez_tools = ezHits.length ? "success" : "skipped";
  // Cloud demo: parse real JSON/JSONL records (see parseCloudDemo). Success
  // only with >=1 valid record; a cloud kind with none parseable fails and
  // flags cloud_unrecognized — never a fabricated success.
  const cloud = plan.cloud_jsonl === "run" ? parseCloudDemo(cas.tree, kind) : { rows: 0, actors: [] as string[] };
  const cloudFlags =
    plan.cloud_jsonl === "run" && !cloud.rows
      ? [{ code: "cloud_unrecognized", severity: "gap" as const, message: "Cloud log present but no parseable cloud records found." }]
      : [];
  stages.cloud_jsonl = plan.cloud_jsonl === "run" ? (cloud.rows ? "success" : "failed") : "skipped";
  // New-tier stages have no demo parser yet: never fabricate success.
  // Queued work (Linux worker) is recorded as skipped, plus a flag below.
  // Disk/memory images: every analysis stage stays skipped — the image is
  // queued for the Linux worker, never parsed on the Windows mill.
  for (const id of ["image_probe", "sleuth_kit", "volatility", "plaso_timeline", "linux", "velo_unzip"] as StageId[]) {
    stages[id] = "skipped";
  }
  // New-kind stages (evidence expansion): the demo has no TS parser for
  // these, so never fabricate rows. A `run` stage is shown as success
  // only when a source file of the kind is present (the mill parses it;
  // the demo surfaces the expected CSV names with rows 0). Queued stages
  // stay skipped and are flagged below via queuedFlags.
  const NEW_KIND_STAGES: Record<string, StageId> = {
    network_pcap: "pcap_summary",
    network_flow: "network_logs",
    zeek: "network_logs",
    email_mailbox: "email_parse",
    browser_artifacts: "browser_sqlite",
    mobile_backup: "mobile_parse",
    identity_logs: "identity_logs",
    container_image: "container_inventory",
    database: "database_dump",
  };
  const newStage = NEW_KIND_STAGES[kind];
  if (newStage) {
    stages[newStage] = plan[newStage] === "run" ? "success" : "skipped";
    for (const id of ["pcap_summary", "flow_parse", "zeek_parse", "email_parse", "browser_sqlite", "mobile_parse", "network_logs", "identity_logs", "container_inventory", "database_dump"] as StageId[]) {
      if (id !== newStage && stages[id] === "idle") stages[id] = "skipped";
    }
  }
  const queuedFlags = (Object.entries(plan) as [StageId, string][])
    .filter(([, v]) => v === "queued")
    .map(([id]) => ({
      code: id === "linux" ? "linux_worker_required" : `${id}_queued`,
      severity: "info" as const,
      message: `${id} queued for the Linux worker; recorded as skipped on the Windows mill.`,
    }));
  for (const [id, v] of Object.entries(stages) as [StageId, StageStatus][]) {
    if (v === "idle") stages[id] = "skipped";
  }
  stages.digest = "success";

  const extra = [
    ...syn.conn.map((c) => ({ user: c.user, username: c.username, sources: ["synoconndb"] })),
    ...syn.sys.map((s) => ({ user: s.username, sources: ["synosysdb"] })),
    ...syn.syn.map((s) => ({ user: s.user, username: s.username, sources: [s.label.toLowerCase()] })),
    ...linux.map((h) => ({ user: h.user, sources: [h.family] })),
    ...history.map((h) => ({ user: h.user, sources: ["history"] })),
    ...cloud.actors.map((user) => ({ user, sources: ["cloud"] })),
  ];
  const asset = buildHostAsset(cas.tree, cas.archiveName, kind, extra);
  const host = asset.hostname;
  const hist = history.map((h) => ({ ...h, host }));

  const decision =
    kind === "velo_windows"
      ? "Windows mill: JSON→CSV, RECmd, Hayabusa. UAC stages skipped."
      : kind === "disk_image" || kind === "memory_image"
        ? "Disk/memory image queued for the Linux worker. All analysis stages skipped on the Windows mill."
        : kind.startsWith("cloud_")
          ? "Cloud log: JSONL/JSON → cloud_events.csv. Hayabusa/RECmd skipped; plaso queued."
          : kind === "uac_synology"
            ? "Synology UAC: .SYNOCONNDB/.SYNOSYSDB → CSV, ash/bash history, Linux IR logs. Hayabusa skipped."
            : kind === "uac_esxi"
              ? "ESXi UAC: hostd/shell/vmkernel signals. Hayabusa/RECmd skipped."
              : kind === "network_pcap"
                ? "PCAP: hash in place, queued. Never dissected on the Windows mill."
                : kind === "network_flow" || kind === "zeek"
                  ? "Network logs: stdlib parse → network_flows.csv / zeek_<path>.csv. Hayabusa/RECmd/EZ skipped."
                  : kind === "email_mailbox"
                    ? "Email: .mbox/.eml → email_messages.csv / email_attachments.csv; binary PST/OST/EDB/MSG queued per-file."
                    : kind === "browser_artifacts"
                      ? "Browser: read-only SQLite copy, allowlisted tables → browser_*.csv. Hayabusa/RECmd/EZ skipped."
                      : kind === "mobile_backup"
                        ? "Mobile backup: hash-only inventory; queued for the worker. Never extracted or decrypted."
                        : kind === "identity_logs"
                          ? "Identity logs: stdlib JSON/JSONL/CSV → identity_events.csv. Hayabusa/RECmd/EZ skipped."
                          : kind === "container_image"
                            ? "Container image: list-only tar inventory → container_inventory.csv. Layers never unpacked."
                            : kind === "database"
                              ? "Database: SQLite schema-only → database_tables.csv; .sql dumps queued. No row content."
                              : "Unix UAC: auth/syslog/audit/history. Hayabusa skipped.";

  const base = {
    kind,
    collection,
    host,
    files,
    flags: [...syn.flags, ...cloudFlags, ...queuedFlags],
    conn: syn.conn,
    sys: syn.sys,
    syn: syn.syn,
    history: hist,
    esxi,
    linux,
    hayabusa,
    cloudRows: cloud.rows,
    jsonCsvFiles,
    recmdNote,
    decision,
    asset,
  };
  const digest = buildDigest(base);
  const result: PipelineResult = { ...base, digest, artifacts: [], stages };
  result.artifacts = catalogArtifacts(result);
  if (stages.cloud_jsonl === "success") {
    const src = files.find((f) => /\.(json|jsonl)$/i.test(f.path));
    result.artifacts.push({
      id: `${host}::cloud_events.csv`,
      collection,
      host,
      path: src?.path ?? "cloud_events.csv",
      outFile: "cloud_events.csv",
      label: "Cloud events",
      family: "cloud",
      stage: "cloud_jsonl",
      rows: cloud.rows,
      present: true,
    });
  }
  return result;
}
