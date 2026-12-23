import type { ConnRow, QualityFlag, SynRow, SysRow } from "./types";

function epochIso(epoch: number | null): string {
  if (!epoch) return "";
  let n = epoch;
  if (n > 10 ** 12) n = n / 1000;
  try {
    return new Date(n * 1000).toISOString().replace(/\.\d+Z$/, "Z");
  } catch {
    return "";
  }
}

/** Parse an epoch (s/ms/float) or ISO/date string into epoch seconds. */
function parseTs(raw: string | undefined): number | null {
  const v = (raw ?? "").trim();
  if (!v) return null;
  if (/^-?\d+(\.\d+)?$/.test(v)) {
    const n = Number(v);
    if (!Number.isFinite(n) || n <= 0) return null;
    return n > 10 ** 12 ? n / 1000 : n;
  }
  const parsed = Date.parse(v);
  return Number.isNaN(parsed) ? null : parsed / 1000;
}

/** Minimal CSV line split: quoted fields, "" escapes, embedded commas. */
function splitCsv(line: string): string[] {
  const out: string[] = [];
  let cur = "";
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quoted) {
      if (ch === '"') {
        if (line[i + 1] === '"') { cur += '"'; i++; } else quoted = false;
      } else cur += ch;
    } else if (ch === '"') quoted = true;
    else if (ch === ",") { out.push(cur); cur = ""; }
    else cur += ch;
  }
  out.push(cur);
  return out.map((c) => c.trim());
}

const normHeader = (h: string) => h.trim().toLowerCase().replace(/^"|"$/g, "").replace(/[\s-]+/g, "_");

type RowView = { header: string[]; cells: string[]; line: string };
const pick = (r: RowView, aliases: string[]): string => {
  for (const a of aliases) {
    const i = r.header.indexOf(a);
    if (i >= 0 && r.cells[i]) return r.cells[i];
  }
  return "";
};
const pickIdx = (r: RowView, aliases: string[]): number => {
  for (const a of aliases) {
    const i = r.header.indexOf(a);
    if (i >= 0) return i;
  }
  return -1;
};

const TIME = ["time", "tstamp", "timestamp", "ts", "epoch", "datetime", "date", "created_at", "log_time", "time_stamp"];
const USER = ["username", "user", "user_name", "uname", "account", "login", "user_id"];
const IP = ["ip", "ipaddr", "ip_address", "remote_ip", "src_ip", "source_ip", "client_ip", "addr", "host_ip"];
const LEVEL = ["level", "severity", "pri", "priority", "loglevel", "log_level"];
const MSG = ["msg", "message", "log", "event", "description", "desc", "text", "detail", "details", "content", "info"];

function fallbackMsg(r: RowView, used: Set<number>): string {
  const rest = r.cells.filter((c, i) => c && !used.has(i));
  return rest.join(" ") || r.line;
}

export type SynExport = { label: string; table: string };

/**
 * Parse a CSV-export basename into its Synology DB label + table.
 * Accepts `<label>_<table>.csv` and bare `<label>.csv`, with or without
 * the leading dot (e.g. `.SYNOSYSLOGDB_logs.csv`, `SYNODRIVE_files.csv`).
 * Returns null for non-.SYN*DB exports and for raw DB / -wal / -shm files:
 * this parser reads CSV exports only, never live SQLite.
 */
export function synExportLabel(basename: string): SynExport | null {
  const b = basename.replace(/\\/g, "/").split("/").pop() ?? "";
  if (!/\.csv$/i.test(b) || /-(?:wal|shm|journal)$/i.test(b)) return null;
  const stem = b.slice(0, -4);
  const m = stem.match(/^\.?((?:synodrive|synopostgres)[a-z0-9]*|syn[a-z0-9]*db)(?:_(.+))?$/i);
  if (!m || !m[1].toLowerCase().startsWith("syn")) return null;
  return { label: m[1].toUpperCase(), table: (m[2] ?? "").toLowerCase() };
}

export function parseSynology(
  tree: Record<string, string>,
  flags: QualityFlag[],
): { conn: ConnRow[]; sys: SysRow[]; syn: SynRow[]; generic: SynRow[]; flags: QualityFlag[] } {
  const conn: ConnRow[] = [];
  const sys: SysRow[] = [];
  const syn: SynRow[] = [];
  let sawDrive = false;
  let sawPostgres = false;

  for (const [path, body] of Object.entries(tree)) {
    const b = path.replace(/\\/g, "/").split("/").pop() ?? "";
    const exp = synExportLabel(b);
    if (!exp) continue; // CSV exports of .SYN*DB only — no live DB access.
    if (exp.label.startsWith("SYNODRIVE")) sawDrive = true;
    if (exp.label.startsWith("SYNOPOSTGRES")) sawPostgres = true;
    const lines = body.trim().split(/\r?\n/).filter((l) => l.trim());
    if (lines.length < 2) continue;
    const header = splitCsv(lines[0]).map(normHeader);

    if (exp.label === "SYNOCONNDB") {
      // Fast path: connection rows.
      for (let i = 1; i < lines.length; i++) {
        const r: RowView = { header, cells: splitCsv(lines[i]), line: lines[i] };
        const ts = parseTs(pick(r, TIME));
        const used = new Set([pickIdx(r, TIME), pickIdx(r, USER), pickIdx(r, IP), pickIdx(r, LEVEL)].filter((n) => n >= 0));
        conn.push({
          id: `${path}:${i}`,
          sourceDb: path,
          tsEpoch: ts,
          tsUtc: epochIso(ts),
          level: pick(r, LEVEL),
          username: pick(r, USER),
          user: pick(r, USER),
          uid: pick(r, ["uid", "user_id"]),
          ip: pick(r, IP),
          protocol: pick(r, ["protocol", "proto", "service"]),
          token: pick(r, ["token"]),
          useragent: pick(r, ["useragent", "user_agent"]),
          msg: pick(r, MSG) || fallbackMsg(r, used),
        });
      }
      continue;
    }
    if (exp.label === "SYNOSYSDB") {
      // Fast path: system rows.
      for (let i = 1; i < lines.length; i++) {
        const r: RowView = { header, cells: splitCsv(lines[i]), line: lines[i] };
        const ts = parseTs(pick(r, TIME));
        const used = new Set([pickIdx(r, TIME), pickIdx(r, USER), pickIdx(r, LEVEL)].filter((n) => n >= 0));
        sys.push({
          id: `${path}:${i}`,
          sourceDb: path,
          tsEpoch: ts,
          tsUtc: epochIso(ts),
          level: pick(r, LEVEL),
          username: pick(r, USER),
          msg: pick(r, MSG) || fallbackMsg(r, used),
        });
      }
      continue;
    }
    // Generic: any other .SYN*DB <label>_<table>.csv (SYNOSYSLOGDB,
    // SYNODRIVE*, SYNOPOSTGRES*, SYNOACCOUNTDB, unknown SYN*DB).
    for (let i = 1; i < lines.length; i++) {
      const r: RowView = { header, cells: splitCsv(lines[i]), line: lines[i] };
      const ts = parseTs(pick(r, TIME));
      const used = new Set([pickIdx(r, TIME), pickIdx(r, USER), pickIdx(r, IP), pickIdx(r, LEVEL)].filter((n) => n >= 0));
      const user = pick(r, USER);
      syn.push({
        id: `${path}:${i}`,
        sourceDb: path,
        label: exp.label,
        table: exp.table,
        tsEpoch: ts,
        tsUtc: epochIso(ts),
        level: pick(r, LEVEL),
        username: user,
        user,
        ip: pick(r, IP),
        msg: pick(r, MSG) || fallbackMsg(r, used),
      });
    }
  }

  if (sawDrive) flags.push({ code: "synology_drive", severity: "info", message: "Synology Drive DB CSV export(s) present (SYNODRIVE*); parsed as generic Synology rows, CSV exports only." });
  if (sawPostgres) flags.push({ code: "synology_postgres", severity: "info", message: "Synology PostgreSQL DB CSV export(s) present (SYNOPOSTGRES*); parsed as generic Synology rows, CSV exports only." });
  if (!conn.length) flags.push({ code: "no_synoconn", severity: "gap", message: "No .SYNOCONNDB rows parsed." });
  return { conn, sys, syn, generic: syn, flags };
}
