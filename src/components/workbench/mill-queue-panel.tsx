import { HardDrive, RefreshCw } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { kindLabel } from "@/lib/ftp/kind";
import { cglOpenHref, joinWin } from "@/lib/ftp/paths";
import { millStatusBadge, type MillDiskStatus } from "@/lib/ftp/mill-view";
import type { CollectionKind } from "@/lib/ftp/types";

/**
 * Mill view (.1 Slice 3): the real queue + run history, read from disk by the
 * server (case DB collections rows + mill.log tail). Demo Sweep is separate
 * and labeled — this panel never shows fabricated mill state (spec C10).
 */
export function MillQueuePanel({
  mill,
  error,
  refreshing,
  onRefresh,
}: {
  mill: MillDiskStatus | null;
  error: string | null;
  refreshing: boolean;
  onRefresh: () => void;
}) {
  return (
    <section className="mb-6 rounded-lg border border-border bg-surface p-4">
      <div className="mb-3 flex flex-wrap items-end justify-between gap-2">
        <div className="flex items-start gap-3">
          <HardDrive className="mt-0.5 size-4 text-accent" />
          <div>
            <p className="text-sm font-medium">Mill — disk state</p>
            <p className="mt-0.5 max-w-xl text-xs text-muted">
              Read from the mill's own durable state (case DB + mill log). This is what the scheduled CGL Mill task
              actually wrote — not the demo sweep.
            </p>
          </div>
        </div>
        <div className="flex items-center gap-2">
          {mill ? <Badge variant={mill.dbAvailable ? "ok" : "warn"}>{mill.dbAvailable ? "case DB" : "no case DB"}</Badge> : null}
          <Button type="button" size="sm" variant="outline" onClick={onRefresh} disabled={refreshing}>
            <RefreshCw className={refreshing ? "animate-spin size-4" : "size-4"} />
            Refresh
          </Button>
        </div>
      </div>

      {!mill ? (
        <p className="text-sm text-muted">{error ? `Mill state unavailable: ${error}` : "Reading mill state…"}</p>
      ) : (
        <>
          <p className="font-mono text-[0.7rem] text-subtle">
            {mill.caseDb}
            {mill.dbError ? ` — ${mill.dbError}` : ""}
          </p>
          {mill.collections.length ? (
            <ul className="mt-2 space-y-1">
              {mill.collections.map((c) => (
                <li key={c.id} className="flex flex-wrap items-center gap-2 rounded-md border border-border bg-bg px-3 py-1.5">
                  <a
                    href={cglOpenHref(joinWin(mill.csvOutput, c.id))}
                    title={`${joinWin(mill.csvOutput, c.id)}\nOpens the collection's CSVOutput folder in Explorer.`}
                    className="min-w-0 max-w-[18rem] truncate font-mono text-xs text-accent underline-offset-2 hover:underline"
                  >
                    {c.id}
                  </a>
                  <span className="font-mono text-[0.65rem] text-muted">
                    {kindLabel(c.kind as CollectionKind)}
                    {c.host && c.host !== c.id ? ` · ${c.host}` : ""}
                  </span>
                  <Badge variant={millStatusBadge(c.status)}>{c.status}</Badge>
                  <span className="ml-auto font-mono text-[0.65rem] text-subtle" title={c.updatedAt}>
                    {c.updatedAt || c.completedAt || "—"}
                  </span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-2 text-sm text-muted">
              No collections in the case DB yet — the mill has not completed a sweep. Drop archives in the ingest
              folder and let the scheduled task run (or launch cgl.cmd once).
            </p>
          )}

          <div className="mt-4">
            <p className="mb-1 font-mono text-[0.65rem] uppercase tracking-wider text-subtle">Run history (mill.log tail)</p>
            {mill.log.tail.length ? (
              <pre className="max-h-56 overflow-auto rounded-md border border-border bg-bg px-3 py-2 font-mono text-[0.65rem] leading-relaxed text-muted">
                {mill.log.tail.join("\n")}
              </pre>
            ) : (
              <p className="font-mono text-[0.7rem] text-subtle">No mill log at {mill.log.path} yet.</p>
            )}
          </div>
        </>
      )}
    </section>
  );
}
