import { useCallback, useEffect, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { loadSettings, saveSettings } from "@/lib/settings/functions";
import { PROVIDERS, type ProviderId, type SettingsPatch, type SettingsView } from "@/lib/settings/types";

type ProviderForm = { baseUrl: string; apiKey: string; enabled: boolean };

type Form = {
  irisBaseUrl: string;
  irisCaseId: string;
  irisApiKey: string;
  vtApiKey: string;
  mispUrl: string;
  mispAuthKey: string;
  providers: Record<ProviderId, ProviderForm>;
};

function emptyProviders(): Record<ProviderId, ProviderForm> {
  const out = {} as Record<ProviderId, ProviderForm>;
  for (const p of PROVIDERS) out[p.id] = { baseUrl: "", apiKey: "", enabled: false };
  return out;
}

const EMPTY_FORM: Form = {
  irisBaseUrl: "",
  irisCaseId: "",
  irisApiKey: "",
  vtApiKey: "",
  mispUrl: "",
  mispAuthKey: "",
  providers: emptyProviders(),
};

function Field({
  id,
  label,
  hint,
  value,
  secretSet,
  cleared,
  onChange,
  onClear,
  placeholder,
}: {
  id: string;
  label: string;
  hint: string;
  value: string;
  secretSet?: boolean;
  cleared?: boolean;
  onChange: (v: string) => void;
  onClear?: () => void;
  placeholder?: string;
}) {
  return (
    <div className="min-w-0">
      <div className="flex items-center justify-between gap-2">
        <label htmlFor={id} className="block text-sm font-medium text-fg">
          {label}
        </label>
        {secretSet !== undefined ? (
          <span className="flex items-center gap-2">
            <Badge variant={cleared ? "warn" : secretSet ? "ok" : "default"}>
              {cleared ? "clear pending" : secretSet ? "set" : "not set"}
            </Badge>
            {secretSet && !cleared ? (
              <button
                type="button"
                className="text-xs text-muted underline underline-offset-2 hover:text-fg"
                onClick={onClear}
              >
                Clear
              </button>
            ) : null}
          </span>
        ) : null}
      </div>
      <p className="mt-0.5 text-xs text-muted">{hint}</p>
      <input
        id={id}
        type={secretSet !== undefined ? "password" : "text"}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={secretSet ? "•••••••• (set — type to replace)" : placeholder}
        spellCheck={false}
        autoComplete="off"
        className="mt-2 h-11 w-full rounded-sm border border-border bg-bg px-3 font-mono text-sm text-fg outline-none focus-visible:ring-2 focus-visible:ring-ring"
      />
    </div>
  );
}

function Section({ title, description, children }: { title: string; description: string; children: React.ReactNode }) {
  return (
    <section className="mb-6 rounded-lg border border-border bg-surface p-4">
      <h2 className="text-base font-semibold text-fg">{title}</h2>
      <p className="mt-1 text-sm text-muted">{description}</p>
      <div className="mt-4 grid gap-4 md:grid-cols-2">{children}</div>
    </section>
  );
}

export function SettingsPanel() {
  const [view, setView] = useState<SettingsView | null>(null);
  const [form, setForm] = useState<Form>(EMPTY_FORM);
  const [cleared, setCleared] = useState<Set<string>>(new Set());
  const [saving, setSaving] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setError(null);
    try {
      const next = await loadSettings();
      const providers = emptyProviders();
      for (const p of PROVIDERS) {
        const cur = next.models.providers[p.id];
        providers[p.id] = { baseUrl: cur.baseUrl, apiKey: "", enabled: cur.enabled };
      }
      setView(next);
      setForm({
        irisBaseUrl: next.iris.baseUrl,
        irisCaseId: next.iris.caseId,
        irisApiKey: "",
        vtApiKey: "",
        mispUrl: next.enrichment.mispUrl,
        mispAuthKey: "",
        providers,
      });
      setCleared(new Set());
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const set = (key: Exclude<keyof Form, "providers">) => (v: string) => {
    setForm((f) => ({ ...f, [key]: v }));
    if (key === "irisApiKey" || key === "vtApiKey" || key === "mispAuthKey") {
      setCleared((c) => {
        if (!c.has(key)) return c;
        const next = new Set(c);
        next.delete(key);
        return next;
      });
    }
  };

  const setProvider = (id: ProviderId, patch: Partial<ProviderForm>) => {
    setForm((f) => ({ ...f, providers: { ...f.providers, [id]: { ...f.providers[id], ...patch } } }));
    if (patch.apiKey !== undefined && patch.apiKey !== "") {
      setCleared((c) => {
        const key = `provider:${id}`;
        if (!c.has(key)) return c;
        const next = new Set(c);
        next.delete(key);
        return next;
      });
    }
  };

  const clearSecret = (key: string) => {
    if (key.startsWith("provider:")) {
      const id = key.slice("provider:".length) as ProviderId;
      setForm((f) => ({ ...f, providers: { ...f.providers, [id]: { ...f.providers[id], apiKey: "" } } }));
    } else {
      setForm((f) => ({ ...f, [key]: "" }));
    }
    setCleared((c) => new Set(c).add(key));
  };

  async function save() {
    setSaving(true);
    setNotice(null);
    setError(null);
    try {
      const providers: NonNullable<NonNullable<SettingsPatch["models"]>["providers"]> = {};
      for (const p of PROVIDERS) {
        const entry = form.providers[p.id];
        const key = `provider:${p.id}`;
        providers[p.id] = {
          baseUrl: entry.baseUrl,
          enabled: entry.enabled,
          ...(entry.apiKey.trim() ? { apiKey: entry.apiKey.trim() } : cleared.has(key) ? { apiKey: null } : {}),
        };
      }
      const patch: SettingsPatch = {
        iris: {
          baseUrl: form.irisBaseUrl,
          caseId: form.irisCaseId,
          ...(form.irisApiKey.trim() ? { apiKey: form.irisApiKey.trim() } : cleared.has("irisApiKey") ? { apiKey: null } : {}),
        },
        enrichment: {
          mispUrl: form.mispUrl,
          ...(form.vtApiKey.trim() ? { virustotalApiKey: form.vtApiKey.trim() } : cleared.has("vtApiKey") ? { virustotalApiKey: null } : {}),
          ...(form.mispAuthKey.trim() ? { mispAuthKey: form.mispAuthKey.trim() } : cleared.has("mispAuthKey") ? { mispAuthKey: null } : {}),
        },
        models: { providers },
      };
      const next = await saveSettings({ data: patch });
      setView(next);
      setForm((f) => ({
        ...f,
        irisApiKey: "",
        vtApiKey: "",
        mispAuthKey: "",
        providers: Object.fromEntries(
          Object.entries(f.providers).map(([id, p]) => [id, { ...p, apiKey: "" }]),
        ) as Record<ProviderId, ProviderForm>,
      }));
      setCleared(new Set());
      setNotice("Settings saved.");
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="mb-6">
      <div className="mb-4 flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-lg font-semibold text-fg">Settings</h1>
          <p className="mt-1 max-w-3xl text-sm text-muted">
            Connections and credentials are stored server-side, mode 0600, and never returned to the browser — the
            badges only say whether a value is set. Environment variables remain the fallback for the IRIS trio (
            <code className="font-mono text-xs">CGL_IRIS_BASE_URL</code>,{" "}
            <code className="font-mono text-xs">CGL_IRIS_CASE_ID</code>,{" "}
            <code className="font-mono text-xs">CGL_IRIS_API_KEY</code>).
          </p>
        </div>
        <Button type="button" onClick={() => void save()} disabled={saving || !view}>
          {saving ? "Saving…" : "Save settings"}
        </Button>
      </div>

      {notice ? (
        <p className="mb-4 rounded-md border border-border bg-surface-2 px-3 py-2 text-sm text-fg">{notice}</p>
      ) : null}
      {error ? (
        <p className="mb-4 rounded-md border border-destructive/40 bg-surface-2 px-3 py-2 text-sm text-destructive">
          {error}
        </p>
      ) : null}

      <Section
        title="DFIR-IRIS"
        description="The case system of record. One case per workspace; values here override the environment variables."
      >
        <Field id="iris-url" label="IRIS base URL" hint="Absolute HTTPS URL, e.g. https://iris.lab.internal" value={form.irisBaseUrl} onChange={set("irisBaseUrl")} />
        <Field id="iris-case" label="Case ID" hint="Positive integer of the IRIS case to link this workspace to." value={form.irisCaseId} onChange={set("irisCaseId")} />
        <Field
          id="iris-key"
          label="IRIS API key"
          hint="Bearer token from the IRIS user settings. Stored server-side only."
          value={form.irisApiKey}
          secretSet={view?.iris.apiKey.set}
          cleared={cleared.has("irisApiKey")}
          onChange={set("irisApiKey")}
          onClear={() => clearSecret("irisApiKey")}
        />
      </Section>

      <Section
        title="Enrichment"
        description="Optional indicator enrichment. Lookups are recorded as external material; results never ground a finding on their own."
      >
        <Field
          id="vt-key"
          label="VirusTotal API key"
          hint="Hash/domain/IP reputation lookups."
          value={form.vtApiKey}
          secretSet={view?.enrichment.virustotalApiKey.set}
          cleared={cleared.has("vtApiKey")}
          onChange={set("vtApiKey")}
          onClear={() => clearSecret("vtApiKey")}
        />
        <Field id="misp-url" label="MISP URL" hint="Lab MISP base URL for context and feed lookups." value={form.mispUrl} onChange={set("mispUrl")} />
        <Field
          id="misp-key"
          label="MISP auth key"
          hint="Automation key from MISP (read-only scope recommended)."
          value={form.mispAuthKey}
          secretSet={view?.enrichment.mispAuthKey.set}
          cleared={cleared.has("mispAuthKey")}
          onChange={set("mispAuthKey")}
          onClear={() => clearSecret("mispAuthKey")}
        />
      </Section>

      <Section
        title="Model backends"
        description="Provider credentials for the future investigation seats. Cloud providers receive evidence content the seats read — enable per case, not by default. Keys stay server-side; seats will get per-provider tokens, never these keys."
      >
        {PROVIDERS.map((p) => {
          const entry = form.providers[p.id];
          const key = `provider:${p.id}`;
          return (
            <div key={p.id} className="min-w-0 rounded-md border border-border bg-bg p-3">
              <label className="flex items-center gap-2 text-sm font-medium text-fg">
                <input
                  type="checkbox"
                  checked={entry.enabled}
                  onChange={(e) => setProvider(p.id, { enabled: e.target.checked })}
                  className="size-4 accent-current"
                />
                {p.label}
                {view?.models.providers[p.id].apiKey.set ? <Badge variant="ok">key set</Badge> : null}
              </label>
              <p className="mt-0.5 text-xs text-muted">{p.hint}</p>
              <div className="mt-2 grid gap-2">
                <input
                  aria-label={`${p.label} base URL`}
                  value={entry.baseUrl}
                  onChange={(e) => setProvider(p.id, { baseUrl: e.target.value })}
                  placeholder={p.defaultBaseUrl || "https://…"}
                  spellCheck={false}
                  autoComplete="off"
                  className="h-9 w-full rounded-sm border border-border bg-bg px-2 font-mono text-xs text-fg outline-none focus-visible:ring-2 focus-visible:ring-ring"
                />
                <div className="flex items-center gap-2">
                  <input
                    aria-label={`${p.label} API key`}
                    type="password"
                    value={entry.apiKey}
                    onChange={(e) => setProvider(p.id, { apiKey: e.target.value })}
                    placeholder={view?.models.providers[p.id].apiKey.set ? "•••••••• (set — type to replace)" : "API key"}
                    spellCheck={false}
                    autoComplete="off"
                    className="h-9 min-w-0 flex-1 rounded-sm border border-border bg-bg px-2 font-mono text-xs text-fg outline-none focus-visible:ring-2 focus-visible:ring-ring"
                  />
                  {view?.models.providers[p.id].apiKey.set ? (
                    <button
                      type="button"
                      className="shrink-0 text-xs text-muted underline underline-offset-2 hover:text-fg"
                      onClick={() => clearSecret(key)}
                    >
                      {cleared.has(key) ? "clear pending" : "Clear"}
                    </button>
                  ) : null}
                </div>
              </div>
            </div>
          );
        })}
      </Section>

      {view ? (
        <p className="text-xs text-muted">
          Stored at <code className="font-mono">{view.storagePath}</code>
        </p>
      ) : null}
    </div>
  );
}
