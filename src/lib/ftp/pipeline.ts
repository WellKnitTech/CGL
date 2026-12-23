import { catalogArtifacts } from "./artifacts";
import { classifyCollection } from "./classify";
import { buildDigest } from "./digest";
import { buildHostAsset } from "./inventory";
import { parseEsxi, parseHistory, parseLinuxLogs } from "./linux-logs";
import { idleStages, planStages } from "./plan";
import { archiveStem } from "./paths";
import { parseSynology } from "./synology";
import type { DemoCase, FileNode, HayabusaHit, PipelineResult, StageId, StageStatus } from "./types";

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

export function runPipeline(cas: DemoCase): PipelineResult {
  const files = treeFiles(cas.tree);
  const { kind, flags } = classifyCollection(files, cas.archiveName, cas.tree);
  const plan = planStages(kind);
  const stages: Record<StageId, StageStatus> = idleStages();
  stages.extract = "success";
  stages.classify = "success";
  // ponytail: .1 C1 — collection-name (archive stem) keys the output folders; host stays metadata
  const collection = archiveStem(cas.archiveName);

  const syn = plan.synology_sqlite === "run" ? parseSynology(cas.tree, flags) : { conn: [], sys: [], flags };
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
  // New-tier stages have no demo parser yet: never fabricate success.
  // Queued work (Linux worker) is recorded as skipped, plus a flag below.
  for (const id of ["ez_tools", "image_probe", "sleuth_kit", "volatility", "plaso_timeline", "cloud_jsonl", "linux", "velo_unzip"] as StageId[]) {
    stages[id] = "skipped";
  }
  const queuedFlags = (Object.entries(plan) as [StageId, string][])
    .filter(([, v]) => v === "queued")
    .map(([id]) => ({
      code: id === "linux" ? "linux_worker_required" : `${id}_queued`,
      severity: "info" as const,
      message: `${id} queued for the Linux worker; recorded as skipped on the Windows mill.`,
    }));
  stages.digest = "success";

  const extra = [
    ...syn.conn.map((c) => ({ user: c.user, username: c.username, sources: ["synoconndb"] })),
    ...syn.sys.map((s) => ({ user: s.username, sources: ["synosysdb"] })),
    ...linux.map((h) => ({ user: h.user, sources: [h.family] })),
    ...history.map((h) => ({ user: h.user, sources: ["history"] })),
  ];
  const asset = buildHostAsset(cas.tree, cas.archiveName, kind, extra);
  const host = asset.hostname;
  const hist = history.map((h) => ({ ...h, host }));

  const decision =
    kind === "velo_windows"
      ? "Windows mill: JSON→CSV, RECmd, Hayabusa. UAC stages skipped."
      : kind === "uac_synology"
        ? "Synology UAC: .SYNOCONNDB/.SYNOSYSDB → CSV, ash/bash history, Linux IR logs. Hayabusa skipped."
        : kind === "uac_esxi"
          ? "ESXi UAC: hostd/shell/vmkernel signals. Hayabusa/RECmd skipped."
          : "Unix UAC: auth/syslog/audit/history. Hayabusa skipped.";

  const base = {
    kind,
    collection,
    host,
    files,
    flags: [...syn.flags, ...queuedFlags],
    conn: syn.conn,
    sys: syn.sys,
    history: hist,
    esxi,
    linux,
    hayabusa,
    jsonCsvFiles,
    recmdNote,
    decision,
    asset,
  };
  const digest = buildDigest(base);
  const result: PipelineResult = { ...base, digest, artifacts: [], stages };
  result.artifacts = catalogArtifacts(result);
  return result;
}
