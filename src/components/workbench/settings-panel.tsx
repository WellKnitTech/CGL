import { useEffect, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { loadSettings, saveSettings } from "@/lib/settings/functions";
import type { SettingsPatch, SettingsView } from "@/lib/settings/types";

type Form = { irisBaseUrl: string; irisCaseId: string; irisApiKey: string };
const EMPTY_FORM: Form = { irisBaseUrl: "", irisCaseId: "", irisApiKey: "" };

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

  // Initial load only: state is set after the await, not synchronously in
  // the effect.
  useEffect(() => {
    let cancelled = false;
    void loadSettings()
      .then((next) => {
        if (cancelled) return;
        setView(next);
        setForm({ irisBaseUrl: next.iris.baseUrl, irisCaseId: next.iris.caseId, irisApiKey: "" });
        setCleared(new Set());
      })
      .catch((e) => { if (!cancelled) setError(e instanceof Error ? e.message : String(e)); });
    return () => { cancelled = true; };
  }, []);

  const set = (key: keyof Form) => (v: string) => {
    setForm((f) => ({ ...f, [key]: v }));
    if (key === "irisApiKey") setCleared((c) => { const n = new Set(c); n.delete(key); return n; });
  };
  const clearSecret = () => { setForm((f) => ({ ...f, irisApiKey: "" })); setCleared(new Set(["irisApiKey"])); };

  async function save() {
    setSaving(true);
    setNotice(null);
    setError(null);
    try {
      const patch: SettingsPatch = { iris: {
        baseUrl: form.irisBaseUrl, caseId: form.irisCaseId,
        ...(form.irisApiKey.trim() ? { apiKey: form.irisApiKey.trim() } : cleared.has("irisApiKey") ? { apiKey: null } : {}),
      } };
      const next = await saveSettings({ data: patch });
      setView(next);
      setForm((f) => ({ ...f, irisApiKey: "" }));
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
        title="DFIR-IRIS integration (optional)"
        description="Optional case system of record. Leave all three blank to disable IRIS entirely — the workbench, mill, and review state work without it. When set, values here override the environment variables."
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
          onClear={clearSecret}
        />
      </Section>
      {view ? (
        <p className="text-xs text-muted">Stored at <code className="font-mono">{view.storagePath}</code></p>
      ) : null}
    </div>
  );
}
