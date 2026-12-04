import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { getIrisConfig, getIrisConfigFromStore } from "../iris/api.server.ts";
import {
  applyPatch,
  getSettingsView,
  loadStoredSettings,
  saveSettingsPatch,
} from "./store.server.ts";

function withStore(run: (env: Record<string, string | undefined>, dir: string) => void | Promise<void>) {
  const dir = mkdtempSync(join(tmpdir(), "cgl-settings-"));
  const env = { CGL_SETTINGS_PATH: join(dir, "settings.json") } as Record<string, string | undefined>;
  return Promise.resolve(run(env, dir)).finally(() => rmSync(dir, { recursive: true, force: true }));
}

test("empty store yields an unset, redacted view", async () => {
  await withStore((env) => {
    const view = getSettingsView(env);
    assert.equal(view.iris.baseUrl, "");
    assert.equal(view.iris.caseId, "");
    assert.equal(view.iris.apiKey.set, false);
    assert.equal(view.enrichment.virustotalApiKey.set, false);
    assert.equal(view.models.providers.anthropic.apiKey.set, false);
    assert.equal(view.models.providers["azure-foundry"].apiKey.set, false);
    assert.equal(view.storagePath, env.CGL_SETTINGS_PATH);
  });
});

test("save persists secrets on disk and redacts them from the view", async () => {
  await withStore((env) => {
    const view = saveSettingsPatch(
      {
        iris: { baseUrl: "https://iris.example.test/", caseId: "73", apiKey: "synthetic-iris-key" },
        enrichment: { virustotalApiKey: "synthetic-vt-key", mispUrl: "https://misp.example.test", mispAuthKey: "synthetic-misp-key" },
        models: {
          providers: {
            anthropic: { apiKey: "synthetic-anthropic-key", enabled: true },
            openai: { apiKey: "synthetic-openai-key", baseUrl: "https://api.openai.com/v1", enabled: true },
            ollama: { baseUrl: "http://127.0.0.1:11434", enabled: true },
          },
        },
      },
      env,
    );
    // Readback is redacted.
    assert.equal(view.iris.apiKey.set, true);
    assert.equal(view.enrichment.virustotalApiKey.set, true);
    assert.equal(view.models.providers.anthropic.apiKey.set, true);
    assert.equal(view.models.providers.openai.apiKey.set, true);
    assert.equal(view.models.providers.ollama.enabled, true);
    assert.equal(view.iris.baseUrl, "https://iris.example.test");
    const serialized = JSON.stringify(view);
    for (const secret of ["synthetic-iris-key", "synthetic-vt-key", "synthetic-anthropic-key", "synthetic-openai-key"]) {
      assert.ok(!serialized.includes(secret), `secret leaked into the client view: ${secret}`);
    }

    // On disk the values exist (server-only), file is 0600.
    const stored = JSON.parse(readFileSync(env.CGL_SETTINGS_PATH!, "utf8"));
    assert.equal(stored.iris.apiKey, "synthetic-iris-key");
    assert.equal(stored.models.providers.anthropic.apiKey, "synthetic-anthropic-key");
    if (process.platform !== "win32") {
      assert.equal(statSync(env.CGL_SETTINGS_PATH!).mode & 0o777, 0o600);
    }
  });
});

test("patch keeps untouched values and clears with null or empty string", async () => {
  await withStore((env) => {
    saveSettingsPatch({ iris: { baseUrl: "https://iris.example.test", caseId: "73", apiKey: "k" } }, env);
    const afterClear = saveSettingsPatch({ iris: { apiKey: null } }, env);
    assert.equal(afterClear.iris.apiKey.set, false);
    assert.equal(afterClear.iris.baseUrl, "https://iris.example.test");
    assert.equal(afterClear.iris.caseId, "73");

    const afterEmpty = saveSettingsPatch({ iris: { caseId: "" } }, env);
    assert.equal(afterEmpty.iris.caseId, "");
    assert.equal(loadStoredSettings(env).iris.baseUrl, "https://iris.example.test");
  });
});

test("enabled provider without URL is rejected when it has no default", async () => {
  await withStore((env) => {
    assert.throws(
      () => saveSettingsPatch({ models: { providers: { "azure-foundry": { enabled: true } } } }, env),
      /Azure AI Foundry is enabled but has no base URL/,
    );
    assert.throws(
      () => saveSettingsPatch({ models: { providers: { custom: { enabled: true } } } }, env),
      /Custom \(OpenAI-compatible\) is enabled but has no base URL/,
    );
    const ok = saveSettingsPatch(
      { models: { providers: { custom: { enabled: true, baseUrl: "https://llm.lab.internal/v1" } } } },
      env,
    );
    assert.equal(ok.models.providers.custom.enabled, true);
    assert.equal(ok.models.providers.custom.baseUrl, "https://llm.lab.internal/v1");
  });
});

test("rejects unsafe URLs and invalid case IDs", async () => {
  await withStore((env) => {
    assert.throws(() => saveSettingsPatch({ iris: { baseUrl: "http://example.com" } }, env), /HTTPS/);
    assert.throws(() => saveSettingsPatch({ iris: { baseUrl: "ftp://example.com" } }, env), /HTTPS/);
    assert.throws(() => saveSettingsPatch({ iris: { baseUrl: "https://user:pass@example.com" } }, env), /HTTPS/);
    assert.throws(() => saveSettingsPatch({ iris: { caseId: "abc" } }, env), /positive integer/);
    assert.throws(() => saveSettingsPatch({ iris: { caseId: "0" } }, env), /positive integer/);
    // loopback http stays allowed for local testing
    const ok = saveSettingsPatch({ iris: { baseUrl: "http://127.0.0.1:8443" } }, env);
    assert.equal(ok.iris.baseUrl, "http://127.0.0.1:8443");
  });
});

test("IRIS config prefers stored GUI values over env, env fills gaps", async () => {
  await withStore((env) => {
    const envWithIris = {
      ...env,
      CGL_IRIS_BASE_URL: "https://env.example.test",
      CGL_IRIS_CASE_ID: "1",
      CGL_IRIS_API_KEY: "env-key",
    };
    // Empty store → env values used.
    const fromEnv = getIrisConfigFromStore(envWithIris);
    assert.equal(fromEnv?.baseUrl, "https://env.example.test");
    assert.equal(fromEnv?.caseId, 1);

    // Stored values win.
    saveSettingsPatch({ iris: { baseUrl: "https://iris.example.test", caseId: "73", apiKey: "stored-key" } }, envWithIris);
    const fromStore = getIrisConfigFromStore(envWithIris);
    assert.equal(fromStore?.baseUrl, "https://iris.example.test");
    assert.equal(fromStore?.caseId, 73);
    assert.equal(fromStore?.apiKey, "stored-key");
  });
});

test("applyPatch is pure and validates only touched fields", () => {
  const base = loadStoredSettings({ CGL_SETTINGS_PATH: join(tmpdir(), "cgl-settings-none.json") });
  const next = applyPatch(base, { models: { providers: { ollama: { baseUrl: "http://127.0.0.1:11434" } } } });
  assert.equal(next.models.providers.ollama.baseUrl, "http://127.0.0.1:11434");
  assert.equal(base.models.providers.ollama.baseUrl, "");
  assert.equal(next.iris.baseUrl, "");
  assert.equal(getIrisConfig({}, null), null);
});
