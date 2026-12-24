import { RefreshCw, ShieldCheck } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { createIrisCaseObject, loadIrisWorkspace } from "@/lib/iris/functions";
import type { IrisWorkspaceState } from "@/lib/iris/api.server";

type Kind = "task" | "evidence" | "ioc" | "asset";
type Field = { name: string; label: string; required?: boolean; type?: "number"; multiline?: boolean; placeholder?: string };

const FIELDS: Record<Kind, Field[]> = {
  task: [
    { name: "task_title", label: "Task title", required: true },
    { name: "task_status_id", label: "Status ID", required: true, type: "number" },
    { name: "task_assignees_id", label: "Assignee user IDs (comma-separated)", placeholder: "Leave blank for unassigned" },
    { name: "task_description", label: "Description", multiline: true },
    { name: "task_tags", label: "Tags" },
  ],
  evidence: [
    { name: "filename", label: "Evidence filename", required: true },
    { name: "file_size", label: "File size in bytes", type: "number" },
    { name: "file_hash", label: "SHA-256 / file hash" },
    { name: "file_description", label: "Description", multiline: true },
  ],
  ioc: [
    { name: "ioc_value", label: "IOC value", required: true },
    { name: "ioc_type_id", label: "IOC type ID", required: true, type: "number" },
    { name: "ioc_tlp_id", label: "TLP ID", required: true, type: "number" },
    { name: "ioc_description", label: "Description", required: true, multiline: true },
    { name: "ioc_tags", label: "Tags" },
  ],
  asset: [
    { name: "asset_name", label: "Asset name", required: true },
    { name: "asset_type_id", label: "Asset type ID", required: true, type: "number" },
    { name: "asset_ip", label: "IP address" },
    { name: "asset_domain", label: "Domain" },
    { name: "asset_description", label: "Description", multiline: true },
  ],
};

const FORM_TITLE: Record<Kind, string> = {
  task: "Create IRIS task",
  evidence: "Register evidence metadata",
  ioc: "Add IOC to this case",
  asset: "Add asset to this case",
};

export function IrisPanel() {
  const [workspace, setWorkspace] = useState<IrisWorkspaceState | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const refresh = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setWorkspace(await loadIrisWorkspace());
    } catch (cause) {
      setError(messageOf(cause));
    } finally {
      setLoading(false);
    }
  }, []);

  // Initial load only: state is set after the await, not synchronously in
  // the effect. Manual refreshes go through `refresh` (with its spinner).
  useEffect(() => {
    let cancelled = false;
    void loadIrisWorkspace()
      .then((next) => { if (!cancelled) setWorkspace(next); })
      .catch((cause) => { if (!cancelled) setError(messageOf(cause)); })
      .finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, []);

  async function create(kind: Kind, values: Record<string, string>): Promise<boolean> {
    setSaving(true);
    setError(null);
    setNotice(null);
    try {
      const result = await createIrisCaseObject({ data: { kind, payload: payloadFor(kind, values) } });
      setNotice(result.duplicate ? "A matching IRIS object already exists; nothing was added." : `${FORM_TITLE[kind]} sent to IRIS.`);
      await refresh();
      return true;
    } catch (cause) {
      setError(messageOf(cause));
      return false;
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="space-y-5">
      <section className="rounded-lg border border-border bg-surface p-4 sm:p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex items-start gap-3">
            <ShieldCheck className="mt-0.5 size-4 text-accent" aria-hidden="true" />
            <div>
              <p className="text-sm font-medium">DFIR-IRIS case workspace</p>
              <p className="mt-1 text-xs text-muted">
                IRIS owns case objects and task state. CGL keeps local processing provenance and per-CSV review state.
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2">
            <Badge variant={loading ? "default" : error ? "warn" : "ok"}>
              {loading ? "connecting" : error ? "offline / error" : workspace?.configured ? "connected" : "not configured"}
            </Badge>
            <Button type="button" size="sm" variant="outline" onClick={() => void refresh()} disabled={loading}>
              <RefreshCw aria-hidden="true" /> Refresh
            </Button>
          </div>
        </div>
        {workspace?.configured ? <p className="mt-4 font-mono text-xs text-subtle">Configured IRIS case · CID {workspace.caseId}</p> : null}
        {workspace && !workspace.configured ? <p className="mt-4 text-sm text-muted">{workspace.message}</p> : null}
        {error ? <p className="mt-4 rounded-md border border-warn/40 bg-surface-2 px-3 py-2 text-sm text-warn" role="alert">{error}</p> : null}
        {notice ? <p className="mt-4 rounded-md border border-border bg-surface-2 px-3 py-2 text-sm text-fg" role="status">{notice}</p> : null}
      </section>

      {workspace?.configured ? (
        <div className="grid gap-4 xl:grid-cols-2">
          <ObjectSection title="Tasks" count={workspace.tasks.length}>
            {workspace.tasks.length ? workspace.tasks.map((task) => (
              <ObjectRow key={task.id || task.title} title={task.title || `Task ${task.id}`} detail={task.description}>
                <Badge variant="kind">{task.status || "Status unknown"}</Badge>
                {task.assignees.length ? <span className="text-xs text-muted">{task.assignees.join(", ")}</span> : null}
              </ObjectRow>
            )) : <Empty>IRIS has no tasks in this case.</Empty>}
            <CreateForm kind="task" statuses={workspace.taskStatuses} disabled={saving} onCreate={create} />
          </ObjectSection>

          <ObjectSection title="Evidence" count={workspace.evidences.length}>
            {workspace.evidences.length ? workspace.evidences.map((evidence) => (
              <ObjectRow key={evidence.id || evidence.filename} title={evidence.filename || `Evidence ${evidence.id}`} detail={evidence.description}>
                {evidence.fileSize ? <span className="font-mono text-xs text-subtle">{evidence.fileSize} bytes</span> : null}
                {evidence.hash ? <span className="truncate font-mono text-xs text-subtle">{evidence.hash}</span> : null}
              </ObjectRow>
            )) : <Empty>No evidence is registered in this case.</Empty>}
            <p className="mt-3 text-xs text-subtle">Metadata only. CGL does not upload evidence binaries.</p>
            <CreateForm kind="evidence" disabled={saving} onCreate={create} />
          </ObjectSection>

          <ObjectSection title="IOCs" count={workspace.iocs.length}>
            {workspace.iocs.length ? workspace.iocs.map((ioc) => (
              <ObjectRow key={ioc.id || `${ioc.type}:${ioc.value}`} title={ioc.value || `IOC ${ioc.id}`} detail={ioc.description}>
                <Badge variant="kind">{ioc.type || "Type unknown"}</Badge>
                {ioc.tlp ? <Badge variant="default">TLP {ioc.tlp}</Badge> : null}
              </ObjectRow>
            )) : <Empty>No IOCs are registered in this case.</Empty>}
            <CreateForm kind="ioc" disabled={saving} onCreate={create} />
          </ObjectSection>

          <ObjectSection title="Assets" count={workspace.assets.length}>
            {workspace.assets.length ? workspace.assets.map((asset) => (
              <ObjectRow key={asset.id || asset.name} title={asset.name || `Asset ${asset.id}`} detail={[asset.ip, asset.domain].filter(Boolean).join(" · ") || asset.description}>
                {asset.type ? <Badge variant="kind">{asset.type}</Badge> : null}
                {asset.status ? <span className="text-xs text-muted">{asset.status}</span> : null}
              </ObjectRow>
            )) : <Empty>No assets are linked to this case.</Empty>}
            <p className="mt-3 text-xs text-subtle">New assets are added explicitly; CGL does not merge or link assets automatically.</p>
            <CreateForm kind="asset" disabled={saving} onCreate={create} />
          </ObjectSection>
        </div>
      ) : null}
    </div>
  );
}

function ObjectSection({ title, count, children }: { title: string; count: number; children: React.ReactNode }) {
  return (
    <section className="rounded-lg border border-border bg-surface p-4 sm:p-5">
      <div className="mb-3 flex items-center justify-between border-b border-border pb-3">
        <h2 className="text-sm font-medium">{title}</h2>
        <Badge variant="default">{count}</Badge>
      </div>
      <div className="space-y-2">{children}</div>
    </section>
  );
}

function ObjectRow({ title, detail, children }: { title: string; detail: string; children: React.ReactNode }) {
  return (
    <article className="rounded-md border border-border/70 bg-bg/50 px-3 py-2.5">
      <div className="flex flex-wrap items-center gap-2">
        <p className="min-w-0 flex-1 break-all text-sm font-medium">{title}</p>
        {children}
      </div>
      {detail ? <p className="mt-1 break-words text-xs text-muted">{detail}</p> : null}
    </article>
  );
}

function Empty({ children }: { children: React.ReactNode }) {
  return <p className="rounded-md border border-dashed border-border px-3 py-4 text-xs text-muted">{children}</p>;
}

function CreateForm({
  kind,
  statuses = [],
  disabled,
  onCreate,
}: {
  kind: Kind;
  statuses?: { id: string; name: string }[];
  disabled: boolean;
  onCreate: (kind: Kind, values: Record<string, string>) => Promise<boolean>;
}) {
  const fields = FIELDS[kind];
  const defaultStatus = statuses.find((status) => status.name.toLowerCase() === "to do")?.id ?? statuses[0]?.id ?? "";
  const [values, setValues] = useState<Record<string, string>>((): Record<string, string> => kind === "task" ? { task_status_id: defaultStatus } : {});
  const [submitting, setSubmitting] = useState(false);

  // No syncing effect: the select already falls back to `defaultStatus`
  // during render, and submit derives it below if the user never touched it.
  async function submit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setSubmitting(true);
    try {
      const effective = kind === "task" && !values.task_status_id && defaultStatus
        ? { ...values, task_status_id: defaultStatus }
        : values;
      if (await onCreate(kind, effective)) setValues(kind === "task" ? { task_status_id: defaultStatus } : {});
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <details className="mt-4 rounded-md border border-border">
      <summary className="cursor-pointer px-3 py-2 text-xs font-medium text-muted hover:text-fg">{FORM_TITLE[kind]}</summary>
      <form className="grid gap-3 border-t border-border p-3" onSubmit={(event) => void submit(event)}>
        {fields.map((field) => (
          <label key={field.name} className="block text-xs text-muted">
            {field.label}{field.required ? " *" : ""}
            {field.name === "task_status_id" && statuses.length ? (
              <select
                required={field.required}
                value={values[field.name] ?? defaultStatus}
                onChange={(event) => setValues((prev) => ({ ...prev, [field.name]: event.target.value }))}
                className="mt-1 h-10 w-full rounded-sm border border-border bg-bg px-2 text-sm text-fg"
              >
                {statuses.map((status) => <option key={status.id} value={status.id}>{status.name} · ID {status.id}</option>)}
              </select>
            ) : field.multiline ? (
              <textarea
                required={field.required}
                value={values[field.name] ?? ""}
                onChange={(event) => setValues((prev) => ({ ...prev, [field.name]: event.target.value }))}
                className="mt-1 min-h-20 w-full rounded-sm border border-border bg-bg px-2 py-2 text-sm text-fg"
              />
            ) : (
              <input
                required={field.required}
                type={field.type ?? "text"}
                min={field.type === "number" ? field.name === "file_size" ? 0 : 1 : undefined}
                step={field.type === "number" ? 1 : undefined}
                value={values[field.name] ?? ""}
                placeholder={field.placeholder}
                onChange={(event) => setValues((prev) => ({ ...prev, [field.name]: event.target.value }))}
                className="mt-1 h-10 w-full rounded-sm border border-border bg-bg px-2 text-sm text-fg"
              />
            )}
          </label>
        ))}
        {kind === "evidence" ? <p className="text-[0.7rem] text-subtle">This sends filename and optional metadata only. No file is selected or uploaded.</p> : null}
        <Button type="submit" size="sm" disabled={disabled || submitting}>
          {submitting ? "Sending…" : FORM_TITLE[kind]}
        </Button>
      </form>
    </details>
  );
}

function payloadFor(kind: Kind, values: Record<string, string>): Record<string, unknown> {
  const payload: Record<string, unknown> = {};
  for (const field of FIELDS[kind]) {
    const value = values[field.name]?.trim() ?? "";
    if (field.name === "task_assignees_id") {
      payload[field.name] = value ? value.split(",").map((id) => Number(id.trim())) : [];
    } else if (field.type === "number" && value) {
      payload[field.name] = Number(value);
    } else if (value) {
      payload[field.name] = value;
    }
  }
  if (kind === "task" && payload.task_assignees_id === undefined) payload.task_assignees_id = [];
  return payload;
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : "IRIS request failed. Check connectivity and server configuration.";
}
