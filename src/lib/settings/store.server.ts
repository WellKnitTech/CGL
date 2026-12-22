import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import type { SettingsPatch, SettingsView } from "./types.ts";

/**
 * Server-only settings store.
 *
 * One JSON file, mode 0600, written atomically. API keys live here (or in the
 * process env as a fallback) and are never returned to the browser — the GUI
 * reads `{ set: boolean }` only.
 */

export type StoredSettings = { iris: { baseUrl: string; caseId: string; apiKey: string } };

const EMPTY: StoredSettings = { iris: { baseUrl: "", caseId: "", apiKey: "" } };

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
  return { iris: { baseUrl: str(raw.iris?.baseUrl), caseId: str(raw.iris?.caseId), apiKey: str(raw.iris?.apiKey) } };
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
  return { iris: {
    baseUrl: assertSafeHttpUrl(patchField(current.iris.baseUrl, patch.iris?.baseUrl), "IRIS URL"),
    caseId: assertCaseId(patchField(current.iris.caseId, patch.iris?.caseId)),
    apiKey: patchField(current.iris.apiKey, patch.iris?.apiKey),
  } };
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
  return { iris: { baseUrl: stored.iris.baseUrl, caseId: stored.iris.caseId, apiKey: secret(stored.iris.apiKey) }, storagePath: settingsPath(env) };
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
