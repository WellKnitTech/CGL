export type IrisConfig = { baseUrl: string; caseId: number; apiKey: string };

import { storedIrisSettings } from "../settings/store.server.ts";

export type IrisCreateKind = "task" | "evidence" | "ioc" | "asset";
type IrisRow = Record<string, unknown>;
type IrisTask = {
  id: string;
  title: string;
  status: string;
  statusId: string;
  description: string;
  tags: string;
  assignees: string[];
};
type IrisEvidence = { id: string; filename: string; fileSize: string; hash: string; description: string; dateAdded: string };
type IrisIoc = { id: string; value: string; type: string; typeId: string; description: string; tags: string; tlp: string };
type IrisAsset = { id: string; name: string; type: string; typeId: string; ip: string; domain: string; description: string; tags: string; status: string };

export type IrisWorkspace = {
  configured: true;
  caseId: number;
  tasks: IrisTask[];
  taskStatuses: { id: string; name: string }[];
  evidences: IrisEvidence[];
  iocs: IrisIoc[];
  assets: IrisAsset[];
};

export type IrisWorkspaceState = IrisWorkspace | {
  configured: false;
  caseId: null;
  message: string;
};

export type IrisCreateResult = {
  duplicate: boolean;
  item: IrisTask | IrisEvidence | IrisIoc | IrisAsset;
};

const ROUTES: Record<IrisCreateKind, { list: string; create: string; key: string }> = {
  task: { list: "/case/tasks/list", create: "/case/tasks/add", key: "tasks" },
  evidence: { list: "/case/evidences/list", create: "/case/evidences/add", key: "evidences" },
  ioc: { list: "/case/ioc/list", create: "/case/ioc/add", key: "ioc" },
  asset: { list: "/case/assets/list", create: "/case/assets/add", key: "assets" },
};

const pendingCreates = new Map<string, Promise<IrisCreateResult>>();

export type StoredIrisValues = { baseUrl: string; caseId: string; apiKey: string };

export function getIrisConfig(
  env: Record<string, string | undefined> = process.env,
  stored: StoredIrisValues | null = null,
): IrisConfig | null {
  // GUI-configured values (server-side settings store) take precedence; env is the fallback.
  const baseUrl = stored?.baseUrl?.trim() || env.CGL_IRIS_BASE_URL?.trim();
  const rawCaseId = stored?.caseId?.trim() || env.CGL_IRIS_CASE_ID?.trim();
  const apiKey = stored?.apiKey?.trim() || env.CGL_IRIS_API_KEY?.trim();
  if (!baseUrl || !rawCaseId || !apiKey) return null; // partial = integration off, not an error

  const caseId = Number(rawCaseId);
  if (!Number.isSafeInteger(caseId) || caseId < 1) throw new Error("IRIS case ID must be a positive integer.");
  let parsed: URL;
  try {
    parsed = new URL(baseUrl);
  } catch {
    throw new Error("IRIS URL must be an absolute HTTPS URL (HTTP is allowed only on localhost for testing).");
  }
  const localHttp = parsed.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname);
  if ((parsed.protocol !== "https:" && !localHttp) || parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error("IRIS URL must be an absolute HTTPS URL (HTTP is allowed only on localhost for testing).");
  }
  return { baseUrl: parsed.toString().replace(/\/+$/, ""), caseId, apiKey };
}

/** Settings store first, env fallback — what server functions should use. */
export function getIrisConfigFromStore(env: Record<string, string | undefined> = process.env): IrisConfig | null {
  try {
    return getIrisConfig(env, storedIrisSettings(env));
  } catch {
    return null; // IRIS is an integration: bad/missing config means "off", never a startup failure
  }
}

export async function getCaseWorkspace(
  config: IrisConfig | null = getIrisConfigFromStore(),
  fetcher: typeof fetch = fetch,
): Promise<IrisWorkspaceState> {
  if (!config) return { configured: false, caseId: null, message: "IRIS is an optional integration. Configure all three values in Settings (or CGL_IRIS_BASE_URL / CGL_IRIS_CASE_ID / CGL_IRIS_API_KEY) to connect one case. The workbench works without it." };

  const [tasksData, evidencesData, iocsData, assetsData] = await Promise.all([
    request(config, ROUTES.task.list, "GET", undefined, fetcher),
    request(config, ROUTES.evidence.list, "GET", undefined, fetcher),
    request(config, ROUTES.ioc.list, "GET", undefined, fetcher),
    request(config, ROUTES.asset.list, "GET", undefined, fetcher),
  ]);
  const tasks = listOf(tasksData, "tasks").map(taskRow);
  const statuses = Array.isArray(object(tasksData).tasks_status) ? object(tasksData).tasks_status as unknown[] : [];
  return {
    configured: true,
    caseId: config.caseId,
    tasks,
    taskStatuses: statuses.filter(isRecord).map((status) => ({ id: text(status.id), name: text(status.status_name) })),
    evidences: listOf(evidencesData, "evidences").map(evidenceRow),
    iocs: listOf(iocsData, "ioc").map(iocRow),
    assets: listOf(assetsData, "assets").map(assetRow),
  };
}

export async function createCaseObject(
  kind: IrisCreateKind,
  input: unknown,
  config: IrisConfig | null = getIrisConfigFromStore(),
  fetcher: typeof fetch = fetch,
): Promise<IrisCreateResult> {
  if (!config) throw new Error("IRIS is not configured on the server.");
  const payload = sanitizePayload(kind, input);
  const cacheKey = JSON.stringify([config.baseUrl, config.caseId, kind, payload]);
  const pending = pendingCreates.get(cacheKey);
  if (pending) {
    const result = await pending;
    return { ...result, duplicate: true };
  }

  const operation = createOnce(kind, payload, config, fetcher);
  pendingCreates.set(cacheKey, operation);
  try {
    return await operation;
  } finally {
    pendingCreates.delete(cacheKey);
  }
}

async function createOnce(
  kind: IrisCreateKind,
  payload: IrisRow,
  config: IrisConfig,
  fetcher: typeof fetch,
): Promise<IrisCreateResult> {
  const route = ROUTES[kind];
  const existing = listOf(await request(config, route.list, "GET", undefined, fetcher), route.key).map(normalizer(kind));
  const duplicate = existing.find((row) => isSameObject(kind, row, payload));
  if (duplicate) return { duplicate: true, item: duplicate };
  const created = await request(config, route.create, "POST", payload, fetcher);
  return { duplicate: false, item: normalize(kind, object(created)) };
}

async function request(
  config: IrisConfig,
  path: string,
  method: "GET" | "POST",
  body: IrisRow | undefined,
  fetcher: typeof fetch,
): Promise<unknown> {
  const url = new URL(`${config.baseUrl}${path}`);
  url.searchParams.set("cid", String(config.caseId));
  let response: Response;
  try {
    response = await fetcher(url, {
      method,
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${config.apiKey}`,
        ...(body ? { "Content-Type": "application/json" } : {}),
      },
      ...(body ? { body: JSON.stringify(body) } : {}),
      redirect: "error",
      signal: AbortSignal.timeout(15_000),
    });
  } catch {
    throw new Error(method === "POST"
      ? "IRIS is unreachable. A write may have succeeded; refresh the case before retrying."
      : "IRIS is unreachable. Check its server URL and network.");
  }
  if (!response.ok) throw new Error(`IRIS returned HTTP ${response.status}. Check the server response and API access.`);

  let envelope: unknown;
  try {
    envelope = await response.json();
  } catch {
    throw new Error("IRIS returned an invalid response. No response data was exposed to the browser.");
  }
  if (!isRecord(envelope) || envelope.status !== "success") {
    throw new Error("IRIS rejected the request. Check case access and the submitted fields.");
  }
  return envelope.data;
}

function sanitizePayload(kind: IrisCreateKind, input: unknown): IrisRow {
  if (!isRecord(input)) throw new Error("Invalid IRIS object fields.");
  const optional = (key: string) => optionalText(input[key], key);
  switch (kind) {
    case "task": {
      const assignees = input.task_assignees_id;
      if (!Array.isArray(assignees) || !assignees.every((id) => Number.isSafeInteger(Number(id)) && Number(id) > 0)) {
        throw new Error("Task assignee IDs must be positive integers.");
      }
      return {
        task_title: requiredText(input.task_title, "Task title"),
        task_description: optional("task_description"),
        task_tags: optional("task_tags") ?? "",
        task_status_id: positiveId(input.task_status_id, "Task status ID"),
        task_assignees_id: assignees.map(Number),
      };
    }
    case "evidence": {
      const fileSize = optional("file_size");
      if (fileSize && !/^\d+$/.test(fileSize)) throw new Error("Evidence file size must be a non-negative integer.");
      return {
        filename: requiredText(input.filename, "Evidence filename"),
        ...(fileSize ? { file_size: fileSize } : {}),
        ...(optional("file_hash") ? { file_hash: optional("file_hash") } : {}),
        ...(optional("type_id") ? { type_id: optional("type_id") } : {}),
        ...(optional("start_date") ? { start_date: optional("start_date") } : {}),
        ...(optional("end_date") ? { end_date: optional("end_date") } : {}),
        ...(optional("file_description") ? { file_description: optional("file_description") } : {}),
      };
    }
    case "ioc":
      return {
        ioc_type_id: positiveId(input.ioc_type_id, "IOC type ID"),
        ioc_tlp_id: positiveId(input.ioc_tlp_id, "IOC TLP ID"),
        ioc_value: requiredText(input.ioc_value, "IOC value"),
        ioc_description: requiredText(input.ioc_description, "IOC description"),
        ioc_tags: optional("ioc_tags") ?? "",
      };
    case "asset":
      return {
        asset_type_id: String(positiveId(input.asset_type_id, "Asset type ID")),
        asset_name: requiredText(input.asset_name, "Asset name"),
        // The default "Unspecified" status keeps the asset visible in IRIS case-list joins.
        analysis_status_id: "1",
        ...(optional("asset_domain") ? { asset_domain: optional("asset_domain") } : {}),
        ...(optional("asset_ip") ? { asset_ip: optional("asset_ip") } : {}),
        ...(optional("asset_info") ? { asset_info: optional("asset_info") } : {}),
        ...(optional("asset_tags") ? { asset_tags: optional("asset_tags") } : {}),
        ...(optional("asset_description") ? { asset_description: optional("asset_description") } : {}),
      };
  }
}

function isSameObject(kind: IrisCreateKind, row: IrisTask | IrisEvidence | IrisIoc | IrisAsset, payload: IrisRow): boolean {
  if (kind === "ioc") {
    const ioc = row as IrisIoc;
    return ioc.value === payload.ioc_value && ioc.typeId === String(payload.ioc_type_id);
  }
  if (kind === "evidence") {
    const evidence = row as IrisEvidence;
    const sameName = evidence.filename.toLowerCase() === String(payload.filename).toLowerCase();
    const hash = String(payload.file_hash ?? "").toLowerCase();
    return sameName && (!hash || evidence.hash.toLowerCase() === hash);
  }
  if (kind === "asset") {
    const asset = row as IrisAsset;
    return asset.name.toLowerCase() === String(payload.asset_name).toLowerCase()
      && asset.typeId === String(payload.asset_type_id)
      && (!payload.asset_ip || asset.ip === payload.asset_ip)
      && (!payload.asset_domain || asset.domain.toLowerCase() === String(payload.asset_domain).toLowerCase());
  }
  const task = row as IrisTask;
  return task.title.toLowerCase() === String(payload.task_title).toLowerCase()
    && task.description === String(payload.task_description ?? "")
    && (!task.statusId || task.statusId === String(payload.task_status_id));
}

function normalizer(kind: IrisCreateKind): (row: unknown) => IrisTask | IrisEvidence | IrisIoc | IrisAsset {
  return (row) => normalize(kind, object(row));
}
function normalize(kind: IrisCreateKind, row: IrisRow): IrisTask | IrisEvidence | IrisIoc | IrisAsset {
  if (kind === "task") return taskRow(row);
  if (kind === "evidence") return evidenceRow(row);
  if (kind === "ioc") return iocRow(row);
  return assetRow(row);
}
function taskRow(row: IrisRow): IrisTask {
  const assignees = Array.isArray(row.task_assignees) ? row.task_assignees : [];
  return {
    id: text(row.id ?? row.task_id),
    title: text(row.task_title),
    status: text(row.task_status ?? row.task_status_name ?? row.status_name),
    statusId: text(row.task_status_id),
    description: text(row.task_description),
    tags: text(row.task_tags),
    assignees: assignees.filter(isRecord).map((assignee) => text(assignee.name ?? assignee.user ?? assignee.user_name)).filter(Boolean),
  };
}
function evidenceRow(row: IrisRow): IrisEvidence {
  return {
    id: text(row.id ?? row.evidence_id),
    filename: text(row.filename),
    fileSize: text(row.file_size),
    hash: text(row.file_hash),
    description: text(row.file_description),
    dateAdded: text(row.date_added),
  };
}
function iocRow(row: IrisRow): IrisIoc {
  return {
    id: text(row.ioc_id ?? row.id),
    value: text(row.ioc_value),
    type: text(row.ioc_type ?? row.type_name ?? row.ioc_type_name),
    typeId: text(row.ioc_type_id),
    description: text(row.ioc_description),
    tags: text(row.ioc_tags),
    tlp: text(row.tlp_name),
  };
}
function assetRow(row: IrisRow): IrisAsset {
  return {
    id: text(row.asset_id ?? row.id),
    name: text(row.asset_name),
    type: text(row.asset_type ?? row.type),
    typeId: text(row.asset_type_id),
    ip: text(row.asset_ip),
    domain: text(row.asset_domain),
    description: text(row.asset_description),
    tags: text(row.asset_tags),
    status: text(row.asset_compromise_status ?? row.analysis_status),
  };
}

function listOf(value: unknown, key: string): IrisRow[] {
  const list = object(value)[key];
  if (!Array.isArray(list)) throw new Error(`IRIS returned an unexpected ${key} list.`);
  return list.filter(isRecord);
}
function object(value: unknown): IrisRow {
  if (!isRecord(value)) throw new Error("IRIS returned an unexpected response.");
  return value;
}
function isRecord(value: unknown): value is IrisRow {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}
function text(value: unknown): string {
  return typeof value === "string" || typeof value === "number" ? String(value) : "";
}
function requiredText(value: unknown, label: string): string {
  const normalized = optionalText(value, label);
  if (!normalized) throw new Error(`${label} is required.`);
  return normalized;
}
function optionalText(value: unknown, label: string): string | undefined {
  if (value === undefined || value === null || value === "") return undefined;
  if (typeof value !== "string" && typeof value !== "number") throw new Error(`${label} must be text.`);
  const normalized = String(value).trim();
  if (normalized.length > 4_000) throw new Error(`${label} is too long.`);
  return normalized || undefined;
}
function positiveId(value: unknown, label: string): number {
  const id = Number(value);
  if (!Number.isSafeInteger(id) || id < 1) throw new Error(`${label} must be a positive integer.`);
  return id;
}
