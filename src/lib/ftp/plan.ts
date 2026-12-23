import type { CollectionKind, StageId, StagePlan, StageStatus } from "./types";

const WINDOWS: StageId[] = ["json_csv", "recmd", "hayabusa"];
const UAC: StageId[] = ["synology_sqlite", "esxi_logs", "linux_common", "linux_logs"];
const CORE: StageId[] = ["extract", "classify", "digest"];
// Linux-worker stages: queued from the Windows mill, never run there.
const LINUX_WORKER: StageId[] = ["image_probe", "sleuth_kit", "volatility", "plaso_timeline", "linux"];
const NEW: StageId[] = ["ez_tools", "cloud_jsonl", "velo_unzip"];
export const ALL_STAGES: StageId[] = [...CORE, ...WINDOWS, ...UAC, ...NEW, ...LINUX_WORKER];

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
  } else {
    plan.linux_common = "run";
    plan.linux_logs = "run";
  }
  return plan;
}
