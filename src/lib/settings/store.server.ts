import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { PROVIDERS, type ProviderId, type SettingsPatch, type SettingsView } from "./types.ts";

/**
 * Server-only settings store.
 *
 * One JSON file, mode 0600, written atomically. API keys live here (or in the
 * process env as a fallback) and are never returned to the browser — the GUI
 * reads `{ set: boolean }` only.
 */

export type StoredProvider = { baseUrl: string; apiKey: string; enabled: boolean };

export type StoredSettings = {
  iris: { baseUrl: string; caseId: string; apiKey: string };
  enrichment: { virustotalApiKey: string; mispUrl: string; mispAuthKey: string };
  models: { providers: Record<ProviderId, StoredProvider> };
};

function emptyProviders(): Record<ProviderId, StoredProvider> {
  const out = {} as Record<ProviderId, StoredProvider>;
  for (const p of PROVIDERS) out[p.id] = { baseUrl: "", apiKey: "", enabled: false };
  return out;
}

const EMPTY: StoredSettings = {
  iris: { baseUrl: "", caseId: "", apiKey: "" },
  enrichment: { virustotalApiKey: "", mispUrl: "", mispAuthKey: "" },
  models: { providers: emptyProviders() },
};

export function settingsPath(env: Record<string, string | undefined> = process.env): string {
  const explicit = env.CGL_SETTINGS_PATH?.trim();
  if (explicit) return explicit;
  const xdg = env.XDG_DATA_HOME?.trim();
  const base = xdg || join(homedir(), ".local", "share");
  return join(base, "cgl", "settings.json");
}

function str(value: unknown): string {
  return typeof value === "string" ? value : "";
}

export function loadStoredSettings(env: Record<string, string | undefined> = process.env): StoredSettings {
  const path = settingsPath(env);
  if (!existsSync(path)) return structuredClone(EMPTY);
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(path, "utf8"));
  } catch {
    throw new Error(`CGL settings file is not valid JSON: ${path}`);
  }
  const raw = (parsed ?? {}) as Record<string, Record<string, unknown>>;
  const rawProviders = (raw.models?.providers ?? {}) as Record<string, Record<string, unknown>>;
  const providers = emptyProviders();
  for (const p of PROVIDERS) {
    const stored = rawProviders[p.id];
    if (!stored) continue;
    providers[p.id] = {
      baseUrl: str(stored.baseUrl),
      apiKey: str(stored.apiKey),
      enabled: stored.enabled === true,
    };
  }
  return {
    iris: {
      baseUrl: str(raw.iris?.baseUrl),
      caseId: str(raw.iris?.caseId),
      apiKey: str(raw.iris?.apiKey),
    },
    enrichment: {
      virustotalApiKey: str(raw.enrichment?.virustotalApiKey),
      mispUrl: str(raw.enrichment?.mispUrl),
      mispAuthKey: str(raw.enrichment?.mispAuthKey),
    },
    models: { providers },
  };
}

/** https, or http only on loopback — the same rule IRIS config enforces. */
export function assertSafeHttpUrl(value: string, label: string): string {
  const trimmed = value.trim();
  if (!trimmed) return "";
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`${label} must be an absolute URL.`);
  }
  const localHttp =
    parsed.protocol === "http:" && ["localhost", "127.0.0.1", "[::1]"].includes(parsed.hostname);
  if ((parsed.protocol !== "https:" && !localHttp) || parsed.username || parsed.password || parsed.search || parsed.hash) {
    throw new Error(`${label} must be an absolute HTTPS URL (HTTP is allowed only on localhost for testing).`);
  }
  return parsed.toString().replace(/\/+$/, "");
}

function assertCaseId(value: string): string {
  const trimmed = value.trim();
  if (!trimmed) return "";
  const n = Number(trimmed);
  if (!Number.isSafeInteger(n) || n < 1) throw new Error("IRIS case ID must be a positive integer.");
  return String(n);
}

function patchField(current: string, next: string | null | undefined): string {
  if (next === undefined) return current;
  if (next === null) return "";
  return next.trim();
}

export function applyPatch(current: StoredSettings, patch: SettingsPatch): StoredSettings {
  const providers = emptyProviders();
  for (const { id, label, defaultBaseUrl } of PROVIDERS) {
    const cur = current.models.providers[id] ?? { baseUrl: "", apiKey: "", enabled: false };
    const next = patch.models?.providers?.[id];
    const rawBase =
      next?.baseUrl === undefined ? cur.baseUrl : next.baseUrl === null ? "" : next.baseUrl;
    const baseUrl = assertSafeHttpUrl(rawBase, `${label} base URL`);
    const enabled = next?.enabled === undefined ? cur.enabled : next.enabled === true;
    if (enabled && !baseUrl && !defaultBaseUrl) {
      throw new Error(`${label} is enabled but has no base URL.`);
    }
    providers[id] = {
      baseUrl,
      apiKey: patchField(cur.apiKey, next?.apiKey),
      enabled,
    };
  }
  return {
    iris: {
      baseUrl: assertSafeHttpUrl(patchField(current.iris.baseUrl, patch.iris?.baseUrl), "IRIS URL"),
      caseId: assertCaseId(patchField(current.iris.caseId, patch.iris?.caseId)),
      apiKey: patchField(current.iris.apiKey, patch.iris?.apiKey),
    },
    enrichment: {
      virustotalApiKey: patchField(current.enrichment.virustotalApiKey, patch.enrichment?.virustotalApiKey),
      mispUrl: assertSafeHttpUrl(patchField(current.enrichment.mispUrl, patch.enrichment?.mispUrl), "MISP URL"),
      mispAuthKey: patchField(current.enrichment.mispAuthKey, patch.enrichment?.mispAuthKey),
    },
    models: { providers },
  };
}

export function saveStoredSettings(next: StoredSettings, env: Record<string, string | undefined> = process.env): void {
  const path = settingsPath(env);
  const dir = dirname(path);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmp = `${path}.${process.pid}.tmp`;
  writeFileSync(tmp, `${JSON.stringify(next, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
  renameSync(tmp, path);
  try {
    chmodSync(path, 0o600);
  } catch {
    // Non-POSIX filesystems may not support chmod; the file was created 0600 where they do.
  }
}

const secret = (value: string) => ({ set: Boolean(value) });

/** Redacted view — safe to send to the browser. */
export function toSettingsView(stored: StoredSettings, env: Record<string, string | undefined> = process.env): SettingsView {
  const providers = {} as SettingsView["models"]["providers"];
  for (const p of PROVIDERS) {
    const cur = stored.models.providers[p.id] ?? { baseUrl: "", apiKey: "", enabled: false };
    providers[p.id] = { baseUrl: cur.baseUrl, apiKey: secret(cur.apiKey), enabled: cur.enabled };
  }
  return {
    iris: { baseUrl: stored.iris.baseUrl, caseId: stored.iris.caseId, apiKey: secret(stored.iris.apiKey) },
    enrichment: {
      virustotalApiKey: secret(stored.enrichment.virustotalApiKey),
      mispUrl: stored.enrichment.mispUrl,
      mispAuthKey: secret(stored.enrichment.mispAuthKey),
    },
    models: { providers },
    storagePath: settingsPath(env),
  };
}

export function getSettingsView(env: Record<string, string | undefined> = process.env): SettingsView {
  return toSettingsView(loadStoredSettings(env), env);
}

export function saveSettingsPatch(
  patch: SettingsPatch,
  env: Record<string, string | undefined> = process.env,
): SettingsView {
  const next = applyPatch(loadStoredSettings(env), patch);
  saveStoredSettings(next, env);
  return toSettingsView(next, env);
}

/** Stored IRIS values only (empty strings when unset) — for config resolution. */
export function storedIrisSettings(
  env: Record<string, string | undefined> = process.env,
): StoredSettings["iris"] {
  try {
    return loadStoredSettings(env).iris;
  } catch {
    // A corrupt settings file must not take IRIS down; the GUI surfaces the error on save/read.
    return structuredClone(EMPTY.iris);
  }
}
