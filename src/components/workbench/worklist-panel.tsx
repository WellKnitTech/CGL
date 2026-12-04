import { useState } from "react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { copyText } from "@/lib/ftp/csv";
import { cglOpenHref, folderOf } from "@/lib/ftp/paths";
import type { ParsedArtifact } from "@/lib/ftp/types";
import type { ReviewEntry, ReviewMap, ReviewStatus } from "@/lib/ftp/review";
import { cn } from "@/lib/utils";

const STATUS_LABEL: Record<ReviewStatus, string> = {
  pending: "Pending",
  in_progress: "In review",
  finished: "Finished",
  na: "N/A",
};

export function WorklistPanel({
  artifacts,
  review,
  analyst,
  title,
  onMark,
  assigneeByHost,
  onTakeHost,
  diskPath,
}: {
  artifacts: ParsedArtifact[];
  review: ReviewMap;
  analyst: string;
  title: string;
  onMark: (id: string, status: ReviewStatus, reason?: string) => void;
  assigneeByHost?: Record<string, string>;
  onTakeHost?: (host: string) => void;
  diskPath?: (a: ParsedArtifact) => string;
}) {
  // .1 C2: reviewed = finished or na; pending/in_progress are still open work.
  const open = artifacts.filter((a) => {
    const st = review[a.id]?.status ?? "pending";
    return st !== "finished" && st !== "na";
  }).length;
  const done = artifacts.length - open;
  const groups = new Map<string, ParsedArtifact[]>();
  for (const a of artifacts) {
    const list = groups.get(a.host) ?? [];
    list.push(a);
    groups.set(a.host, list);
  }
  const hosts = [...groups.keys()].sort((a, b) => {
    const aa = assigneeByHost?.[a] || "zzz";
    const bb = assigneeByHost?.[b] || "zzz";
    if (aa === analyst && bb !== analyst) return -1;
    if (bb === analyst && aa !== analyst) return 1;
    return a.localeCompare(b);
  });

  return (
    <section className="rounded-lg border border-border bg-surface p-4 sm:p-5">
      <div className="mb-3 flex flex-wrap items-end justify-between gap-2">
        <div>
          <p className="font-mono text-[0.65rem] uppercase tracking-wider text-subtle">Worklist</p>
          <h2 className="text-lg font-medium tracking-tight">{title}</h2>
        </div>
        <Badge variant={open ? "warn" : "ok"}>
          {done}/{artifacts.length} reviewed
        </Badge>
      </div>
      <div className="space-y-4">
        {hosts.map((host) => {
          const owner = assigneeByHost?.[host] || "";
          const mine = Boolean(analyst && owner === analyst);
          const items = groups.get(host) ?? [];
          return (
            <div key={host} className="rounded-md border border-border">
              <div className="flex flex-wrap items-center gap-2 border-b border-border px-3 py-2">
                <span className="text-sm font-medium text-fg">{host}</span>
                <Badge variant={owner ? (mine ? "ok" : "kind") : "warn"}>{owner || "unassigned"}</Badge>
                {onTakeHost && !mine ? (
                  <Button type="button" size="sm" variant="ghost" onClick={() => onTakeHost(host)}>
                    Assign to me
                  </Button>
                ) : null}
              </div>
              <ul>
                {items.map((a) => (
                  <li
                    key={a.id}
                    className={cn(
                      "flex flex-wrap items-center gap-2 px-3 py-2 even:bg-bg",
                      review[a.id]?.status === "finished" && "opacity-70",
                    )}
                  >
                    <StatusCell
                      artifactId={a.id}
                      label={a.label}
                      entry={review[a.id]}
                      onMark={onMark}
                    />
                    <span className="min-w-0 flex-1 font-mono text-xs text-fg">{a.label}</span>
                    {diskPath ? (
                      <ArtifactPath path={diskPath(a)} rel={`${a.collection}\\${a.outFile}`} source={a.path} />
                    ) : (
                      <span className="max-w-[18rem] truncate font-mono text-[0.65rem] text-subtle" title={a.outFile}>
                        {a.collection}\\{a.outFile}
                      </span>
                    )}
                    <span className="font-mono text-[0.65rem] text-muted">{a.family}</span>
                    {review[a.id]?.by ? (
                      <span className="font-mono text-[0.65rem] text-subtle" title={review[a.id].osUser ?? ""}>
                        {review[a.id].by}
                        {review[a.id].osUser ? ` · ${review[a.id].osUser}` : ""}
                      </span>
                    ) : null}
                  </li>
                ))}
              </ul>
            </div>
          );
        })}
      </div>
    </section>
  );
}

/** Per-CSV sign-off (.1 C2): pending | in_progress | finished | na, NA needs a reason. */
function StatusCell({
  artifactId,
  label,
  entry,
  onMark,
}: {
  artifactId: string;
  label: string;
  entry?: ReviewEntry;
  onMark: (id: string, status: ReviewStatus, reason?: string) => void;
}) {
  const st: ReviewStatus = entry?.status ?? "pending";
  const [reason, setReason] = useState("");
  const [naOpen, setNaOpen] = useState(false);
  const trimmed = reason.trim();
  return (
    <span className="flex min-w-0 items-center gap-1">
      <select
        value={st}
        aria-label={`Sign-off status for ${label}`}
        onChange={(e) => {
          const next = e.target.value as ReviewStatus;
          if (next === "na") setNaOpen(true);
          else onMark(artifactId, next);
        }}
        className={cn(
          "h-8 rounded-sm border border-border bg-bg px-1 font-mono text-[0.7rem] text-fg",
          st === "finished" && "text-ok",
          st === "na" && "text-muted",
        )}
      >
        {(Object.keys(STATUS_LABEL) as ReviewStatus[]).map((s) => (
          <option key={s} value={s}>
            {STATUS_LABEL[s]}
          </option>
        ))}
      </select>
      {naOpen ? (
        <span className="flex items-center gap-1">
          <input
            autoFocus
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && trimmed.length >= 3) {
                onMark(artifactId, "na", trimmed);
                setNaOpen(false);
                setReason("");
              }
            }}
            placeholder="Why N/A (required)"
            aria-label={`N/A reason for ${label}`}
            className="h-8 w-44 rounded-sm border border-border bg-bg px-2 font-mono text-[0.7rem] text-fg"
          />
          <Button
            type="button"
            size="sm"
            variant="ghost"
            disabled={trimmed.length < 3}
            onClick={() => {
              onMark(artifactId, "na", trimmed);
              setNaOpen(false);
              setReason("");
            }}
          >
            Save
          </Button>
          <button type="button" className="text-xs text-muted hover:text-fg" onClick={() => setNaOpen(false)}>
            ✕
          </button>
        </span>
      ) : st === "na" && entry?.reason ? (
        <span className="max-w-[16rem] truncate font-mono text-[0.65rem] text-muted" title={entry.reason}>
          {entry.reason}
        </span>
      ) : null}
    </span>
  );
}

function ArtifactPath({ path, rel, source }: { path: string; rel: string; source?: string }) {
  const folder = folderOf(path);
  const href = cglOpenHref(path);
  return (
    <a
      href={href}
      title={`${path}\nRaw extract: ${source || "—"}\nOpens CSVOutput in Explorer. Click also copies the folder.`}
      onClick={() => {
        void copyText(folder);
      }}
      className="max-w-[22rem] truncate font-mono text-[0.65rem] text-accent underline-offset-2 hover:underline"
    >
      {rel.replace(/\//g, "\\")}
    </a>
  );
}
