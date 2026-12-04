/**
 * Server-only disk access for the CGL appliance (.1 Slices 2–3).
 *
 * - Review sign-off lives in a JSON sidecar NEXT TO the mill case DB (spec C5
 *   allows "SQLite table or JSON sidecar"). The Python mill owns the DB file;
 *   Node never writes into it, so the two processes can never fight over a
 *   SQLite write lock.
 * - Mill queue / run history is READ from the mill's own durable state: the
 *   case DB `collections` rows (node:sqlite, read-only) and the mill log tail.
 *   The dashboard never fabricates mill state (spec C10).
 *
 * Paths are operator-config via env — NOT client-supplied. The browser's path
 * panel stays a command generator; the server trusts only its environment.
 */
import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { newEventId, normalizeInitials, type ReviewEvent } from "./collab";
import { mapLegacyStatus, type ReviewStatus } from "./review";
import type { MillDiskPaths, MillDiskStatus, MillReviewLog } from "./mill-view";

export function millDiskPaths(env: Record<string, string | undefined> = process.env): MillDiskPaths {
  return {
    caseDb: env.CGL_CASE_DB?.trim() || "E:\\Results\\ftp50.case.db",
    csvOutput: env.CGL_CSV_OUTPUT?.trim() || "E:\\Results\\CSVOutput",
  };
}

/** `ftp50.case.db` -> `ftp50.case.review.json`, next to the DB. */
export function reviewSidecarPath(caseDb: string): string {
  return caseDb.replace(/\.db$/i, "") + ".review.json";
}

const REVIEW_STATUSES: ReviewStatus[] = ["pending", "in_progress", "finished", "na"];

/** Windows USERNAME (or POSIX USER); UPN when the domain env is present (.1 C3). */
function osUserStamp(env: Record<string, string | undefined>): string {
  const user = env.USERNAME?.trim() || env.USER?.trim() || "";
  const domain = env.USERDNSDOMAIN?.trim();
  return user && domain ? `${user}@${domain}` : user;
}

function coerceEvent(raw: unknown): ReviewEvent | null {
  if (!raw || typeof raw !== "object") return null;
  const e = raw as Record<string, unknown>;
  if (typeof e.artifactId !== "string" || !e.artifactId) return null;
  if (typeof e.status !== "string") return null;
  const status = mapLegacyStatus(e.status);
  if (!REVIEW_STATUSES.includes(status)) return null;
  return {
    eventId: typeof e.eventId === "string" && e.eventId ? e.eventId : newEventId(),
    artifactId: e.artifactId.slice(0, 512),
    status,
    reason: typeof e.reason === "string" ? e.reason.slice(0, 512) : "",
    by: typeof e.by === "string" ? e.by : "",
    seatId: typeof e.seatId === "string" ? e.seatId : "",
    at: typeof e.at === "string" ? e.at : new Date().toISOString(),
    ...(typeof e.osUser === "string" && e.osUser ? { osUser: e.osUser } : {}),
  };
}

export function loadReviewLog(env: Record<string, string | undefined> = process.env): MillReviewLog {
  const sidecar = reviewSidecarPath(millDiskPaths(env).caseDb);
  if (!existsSync(sidecar)) return { sidecar, events: [] };
  try {
    const parsed = JSON.parse(readFileSync(sidecar, "utf8")) as unknown;
    const rawEvents = Array.isArray((parsed as { events?: unknown }).events)
      ? ((parsed as { events: unknown[] }).events as unknown[])
      : Array.isArray(parsed)
        ? parsed
        : [];
    const seen = new Set<string>();
    const events: ReviewEvent[] = [];
    for (const raw of rawEvents) {
      const e = coerceEvent(raw);
      if (!e || seen.has(e.eventId)) continue;
      seen.add(e.eventId);
      events.push(e);
    }
    return { sidecar, events };
  } catch {
    // Corrupt sidecar must not brick the worklist; next append rewrites it.
    return { sidecar, events: [] };
  }
}

export type ReviewEventInput = {
  eventId?: string;
  artifactId: string;
  status: ReviewStatus;
  by: string;
  reason?: string;
  seatId?: string;
};

/**
 * Append one sign-off event to the sidecar. Server is the authority on
 * `at` (clock) and `osUser` (identity stamp) — clients only supply the label.
 * NA without a reason is rejected (.1 C2, fail-closed).
 */
export function appendReviewEvent(input: ReviewEventInput, env: Record<string, string | undefined> = process.env): ReviewEvent {
  const artifactId = input.artifactId.trim();
  if (!artifactId || artifactId.length > 512) throw new Error("artifactId is required (max 512 chars).");
  if (!REVIEW_STATUSES.includes(input.status)) throw new Error(`invalid review status: ${input.status}`);
  const reason = (input.reason ?? "").trim();
  if (input.status === "na" && reason.length < 3) {
    throw new Error("N/A requires a reason (at least 3 characters).");
  }
  const log = loadReviewLog(env);
  const event: ReviewEvent = {
    eventId: input.eventId?.trim() || newEventId(),
    artifactId,
    status: input.status,
    reason: reason.slice(0, 512),
    by: normalizeInitials(input.by) || "A",
    seatId: (input.seatId ?? "").slice(0, 64),
    at: new Date().toISOString(),
    ...(osUserStamp(env) ? { osUser: osUserStamp(env) } : {}),
  };
  const events = [...log.events.filter((e) => e.eventId !== event.eventId), event];
  const sidecar = log.sidecar;
  mkdirSync(dirname(sidecar), { recursive: true });
  const tmp = `${sidecar}.${process.pid}.tmp`;
  writeFileSync(tmp, `${JSON.stringify({ version: 1, events }, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
  renameSync(tmp, sidecar);
  try {
    chmodSync(sidecar, 0o600);
  } catch {
    // Non-POSIX filesystems may not support chmod; the file was created 0600 where they do.
  }
  return event;
}

function readLogTail(path: string, maxLines = 50): string[] {
  try {
    const text = readFileSync(path, "utf8");
    const lines = text.split(/\r?\n/).filter(Boolean);
    return lines.slice(-maxLines);
  } catch {
    return [];
  }
}

/** Real mill state from disk: case DB collections + mill log tail. Never demo data. */
export function readMillStatus(env: Record<string, string | undefined> = process.env): MillDiskStatus {
  const paths = millDiskPaths(env);
  const collections: MillDiskStatus["collections"] = [];
  let dbAvailable = false;
  let dbError: string | undefined;
  if (existsSync(paths.caseDb)) {
    let db: DatabaseSync | null = null;
    try {
      db = new DatabaseSync(paths.caseDb, { readOnly: true });
      const rows = db
        .prepare("SELECT id, host, kind, archive, report_json, updated_at FROM collections ORDER BY updated_at DESC")
        .all() as Array<{ id: string; host: string; kind: string; archive: string | null; report_json: string; updated_at: string }>;
      for (const row of rows) {
        let status = "ok";
        let completedAt = "";
        try {
          const report = JSON.parse(row.report_json) as { status?: string; completed_at?: string };
          status = report.status ?? "ok";
          completedAt = report.completed_at ?? "";
        } catch {
          status = "unknown";
        }
        collections.push({
          id: row.id,
          host: row.host ?? row.id,
          kind: row.kind ?? "unknown",
          archive: row.archive ?? "",
          status,
          completedAt,
          updatedAt: row.updated_at ?? "",
        });
      }
      dbAvailable = true;
    } catch (err) {
      dbError = err instanceof Error ? err.message : String(err);
    } finally {
      try {
        db?.close();
      } catch {
        /* already closed or never opened */
      }
    }
  } else {
    dbError = "case DB not found";
  }
  const logPath = join(paths.csvOutput, "logs", "mill.log");
  const tail = readLogTail(logPath);
  return {
    caseDb: paths.caseDb,
    csvOutput: paths.csvOutput,
    dbAvailable,
    dbError,
    collections,
    log: { path: logPath, available: tail.length > 0, tail },
  };
}
