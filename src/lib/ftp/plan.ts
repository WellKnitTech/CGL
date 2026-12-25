import type { CollectionKind, StageId, StagePlan, StageStatus } from "./types";

const WINDOWS: StageId[] = ["json_csv", "recmd", "hayabusa"];
const UAC: StageId[] = ["synology_sqlite", "esxi_logs", "linux_common", "linux_logs"];
const CORE: StageId[] = ["extract", "classify", "digest"];
// Linux-worker stages: queued from the Windows mill, never run there.
const LINUX_WORKER: StageId[] = ["image_probe", "sleuth_kit", "volatility", "plaso_timeline", "linux"];
const NEW: StageId[] = ["ez_tools", "cloud_jsonl", "velo_unzip"];
// R2 evidence-expansion kinds: one queued stage each, everything else skip.
// I2: network_flow + zeek run on the Windows mill via network_logs instead.
const EVIDENCE: Record<string, StageId> = {
  network_pcap: "pcap_summary",
  email_mailbox: "email_parse",
  browser_artifacts: "browser_sqlite",
  mobile_backup: "mobile_parse",
  identity_logs: "identity_logs",
  container_image: "container_inventory",
  database: "database_dump",
};
export const ALL_STAGES: StageId[] = [...CORE, ...WINDOWS, ...UAC, ...NEW, ...LINUX_WORKER, ...Object.values(EVIDENCE), "flow_parse", "zeek_parse", "network_logs"];

export function idleStages(): Record<StageId, StageStatus> {
  return Object.fromEntries(ALL_STAGES.map((s) => [s, "idle"])) as Record<StageId, StageStatus>;
}

const CLOUD: CollectionKind[] = ["cloud_aws", "cloud_azure", "cloud_gcp", "cloud_m365"];

export function planStages(kind: CollectionKind): StagePlan {
  const plan = Object.fromEntries(ALL_STAGES.map((s) => [s, "skip"])) as StagePlan;
  // Classify/digest are not extraction: they run for every kind, including
  // disk/memory images that are queued rather than extracted.
  for (const s of CORE) plan[s] = "run";
  if (kind === "velo_windows") {
    for (const s of WINDOWS) plan[s] = "run";
  } else if (kind === "velo_files" || kind === "velo_offline") {
    // Raw-artifact collections: no Results/*.json tree, so JSON→CSV is off;
    // RECmd/Hayabusa/EZ run on the extracted artifacts.
    plan.recmd = "run";
    plan.hayabusa = "run";
    plan.ez_tools = "run";
    if (kind === "velo_offline") plan.velo_unzip = "run";
  } else if (kind === "disk_image") {
    plan.image_probe = "queued";
    plan.sleuth_kit = "queued";
    plan.plaso_timeline = "queued";
    plan.linux = "queued";
  } else if (kind === "memory_image") {
    plan.image_probe = "queued";
    plan.volatility = "queued";
    plan.plaso_timeline = "queued";
    plan.linux = "queued";
  } else if (CLOUD.includes(kind)) {
    plan.cloud_jsonl = "run";
    plan.plaso_timeline = "queued";
  } else if (kind === "uac_synology") {
    plan.synology_sqlite = "run";
    plan.linux_common = "run";
    plan.linux_logs = "run";
  } else if (kind === "uac_esxi") {
    plan.esxi_logs = "run";
    plan.linux_common = "run";
  } else if (kind === "database") {
    // I8: SQLite schema dump runs on the Windows mill; .sql dumps are
    // queued there (Python plan_stages is format-aware).
    plan.database_dump = "run";
  } else if (kind === "browser_artifacts") {
    // I4: stdlib sqlite3 parser runs on the Windows mill (read-only copy,
    // allowlisted tables only). No Windows/UAC/EZ/cloud stage runs.
    plan.browser_sqlite = "run";
  } else if (kind === "network_flow" || kind === "zeek") {
    // I2: stdlib parsers run on the Windows mill; no Hayabusa/RECmd/EZ/UAC.
    plan.network_logs = "run";
  } else if (kind === "email_mailbox") {
    // I3: stdlib email parse runs on the mill for .mbox/.eml; binary
    // PST/OST/EDB/MSG files queue per-file. No Windows/UAC/EZ stage runs.
    plan.email_parse = "run";
  } else if (kind === "identity_logs") {
    // I6: stdlib JSON/JSONL/CSV parser runs on the Windows mill.
    // No Windows/UAC/EZ/cloud stage runs.
    plan.identity_logs = "run";
  } else if (EVIDENCE[kind]) {
    // R2 stubs: classify+digest only on the Windows mill; the kind's own
    // stage queues to the worker. No Windows/UAC/EZ/cloud stage runs.
    plan[EVIDENCE[kind]] = "queued";
  } else {
    plan.linux_common = "run";
    plan.linux_logs = "run";
  }
  return plan;
}
