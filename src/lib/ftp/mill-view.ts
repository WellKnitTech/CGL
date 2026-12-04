/**
 * Client-safe types for the disk-backed mill view (.1 Slice 3) and the
 * disk-backed review log (.1 Slice 2). Types only — the reading/writing lives
 * in `mill-store.server.ts` so no node:fs / node:sqlite reaches the browser.
 */
import type { ReviewEvent } from "./collab";

export type MillDiskPaths = {
  /** Mill SQLite case DB — operator-set via CGL_CASE_DB, default E:\Results\ftp50.case.db. */
  caseDb: string;
  /** CSVOutput root — operator-set via CGL_CSV_OUTPUT, default E:\Results\CSVOutput. */
  csvOutput: string;
};

export type MillCollectionStatus = {
  /** Collection-name key (.1 C1) — never the hostname. */
  id: string;
  host: string;
  kind: string;
  archive: string;
  /** Straight from the mill's report_json/status — "ok" when the marker carries no status. */
  status: string;
  completedAt: string;
  updatedAt: string;
};

export type MillRunLog = {
  path: string;
  available: boolean;
  tail: string[];
};

export type MillDiskStatus = {
  caseDb: string;
  csvOutput: string;
  dbAvailable: boolean;
  dbError?: string;
  collections: MillCollectionStatus[];
  log: MillRunLog;
};

export type MillReviewLog = {
  sidecar: string;
  events: ReviewEvent[];
};

export function millStatusBadge(status: string): "ok" | "warn" | "gap" {
  if (!status || status === "ok") return "ok";
  if (status === "failed" || status === "extract_failed") return "gap";
  return "warn";
}
