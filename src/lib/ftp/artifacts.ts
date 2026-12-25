import type { FileNode, ParsedArtifact, PipelineResult, StageId } from "./types";

// Mirror of public/ftp_win/ez.py EZ_TOOLS (name -> canonical CSV outputName,
// artifact globs). Keep in sync with that registry; the Python runner is
// authoritative for argv/exe lookup.
export type EzToolSpec = { name: string; outputName: string; globs: string[] };

export const EZ_TOOLS: EzToolSpec[] = [
  { name: "MFTECmd", outputName: "MFTECmd.csv", globs: ["$MFT", "$J", "$LogFile", "$Boot", "$SDS"] },
  { name: "PECmd", outputName: "PECmd.csv", globs: ["*.pf"] },
  { name: "LECmd", outputName: "LECmd.csv", globs: ["*.lnk"] },
  { name: "RBCmd", outputName: "RBCmd.csv", globs: ["$I*", "*.xml"] },
  { name: "JLECmd", outputName: "JLECmd.csv", globs: ["*Destinations-ms"] },
  { name: "AmcacheParser", outputName: "AmcacheParser.csv", globs: ["Amcache.hve", "Amcache.hiv", "Inventory*.db"] },
  { name: "ShellBagsExplorer", outputName: "ShellBagsExplorer.csv", globs: ["NTUSER.DAT", "UsrClass.dat"] },
  { name: "SrumECmd", outputName: "SrumECmd.csv", globs: ["SRUDB.dat"] },
  { name: "DB Browser", outputName: "DB Browser.csv", globs: ["*.db", "*.sqlite*", "*.db3"] },
];

/** Canonical CSV file name for an EZ tool (case-insensitive), or undefined. */
export function ezArtifact(toolName: string): string | undefined {
  return EZ_TOOLS.find((t) => t.name.toLowerCase() === toolName.trim().toLowerCase())?.outputName;
}

function globMatch(value: string, glob: string): boolean {
  const re = new RegExp(`^${glob.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*")}$`, "i");
  return re.test(value);
}

export function ezToolForFile(basename: string): EzToolSpec | undefined {
  return EZ_TOOLS.find((t) => t.globs.some((g) => globMatch(basename, g)));
}

/** Distinct EZ tools with at least one matching input file in the tree. */
export function ezMatches(files: FileNode[]): EzToolSpec[] {
  const seen = new Set<string>();
  const out: EzToolSpec[] = [];
  for (const f of files) {
    const base = f.path.replace(/\\/g, "/").split("/").pop() ?? "";
    const tool = ezToolForFile(base);
    if (tool && !seen.has(tool.name)) {
      seen.add(tool.name);
      out.push(tool);
    }
  }
  return out;
}

function outFile(family: string, label: string): string {
  if (family === "synology" && label.includes("_")) return `${label}.csv`;
  if (family === "synology" && label.toLowerCase().includes("conn")) return "SYNOCONNDB.csv";
  if (family === "synology") return "SYNOSYSDB.csv";
  if (family === "history") return "shell_history.csv";
  if (family === "linux") return "linux_ir_signals.csv";
  if (family === "esxi") return "esxi_signals.csv";
  if (family === "windows") return "hayabusa.csv";
  if (family === "accounts") return "artifacts.csv";
  return "digest.json";
}

export function catalogArtifacts(r: PipelineResult): ParsedArtifact[] {
  const out: ParsedArtifact[] = [];
  const host = r.host;
  const collection = r.collection;
  const add = (path: string, label: string, family: string, stage: StageId, rows: number, present: boolean) => {
    out.push({
      id: `${host}::${path}`,
      collection,
      host,
      path,
      outFile: outFile(family, label),
      label,
      family,
      stage,
      rows,
      present,
    });
  };
  for (const f of r.files) {
    const b = f.path.replace(/\\/g, "/").split("/").pop()?.toLowerCase() ?? "";
    if (b === "uac.log" || b === "collection.json" || b === "hostname") add(f.path, b, "identity", "classify", 1, true);
    if (b === "passwd" || b === "passwd-") add(f.path, b, "accounts", "linux_common", 1, true);
    if (b.includes("synoconndb")) add(f.path, ".SYNOCONNDB", "synology", "synology_sqlite", r.conn.length, true);
    if (b.includes("synosysdb")) add(f.path, ".SYNOSYSDB", "synology", "synology_sqlite", r.sys.length, true);
    const synMatch = b.match(/^\.?((?:synodrive|synopostgres)[a-z0-9]*|syn[a-z0-9]*db)(?:_(.+))?\.csv$/);
    if (synMatch && !b.includes("synoconndb") && !b.includes("synosysdb")) {
      const label = `${synMatch[1].toUpperCase()}${synMatch[2] ? `_${synMatch[2]}` : ""}`;
      add(f.path, label, "synology", "synology_sqlite", r.syn.filter((s) => s.sourceDb === f.path).length, true);
    }
    if (b.endsWith("_history") || b === ".history") add(f.path, b, "history", "linux_common", r.history.length, true);
    if (/(auth\.log|secure|syslog|messages|audit|nginx|cron|system\.log|install\.log|synoscgi)/.test(b)) {
      add(f.path, b, "linux", "linux_logs", r.linux.filter((h) => h.log === f.path).length, true);
    }
    if (/(shell|hostd|vmkernel|vobd)\.log$/.test(b)) add(f.path, b, "esxi", "esxi_logs", r.esxi.filter((h) => h.log === f.path).length, true);
  }
  if (r.hayabusa.length) add("hayabusa.csv", "Hayabusa", "windows", "hayabusa", r.hayabusa.length, true);
  // EZ Tools: only when the demo stage succeeded (a matching input exists).
  // rows stays 0 — the demo has no EZ parser, so never fabricate a row count.
  // DB Browser is excluded, mirroring pipeline.ts: it needs a configured
  // SQL script, so a bare .db must not surface a CSV here either.
  if (r.stages.ez_tools === "success") {
    const used = new Set<string>();
    for (const tool of EZ_TOOLS.filter((t) => t.name !== "DB Browser")) {
      const match = r.files.find((f) => {
        if (used.has(f.path)) return false;
        const base = f.path.replace(/\\/g, "/").split("/").pop() ?? "";
        return tool.globs.some((g) => globMatch(base, g));
      });
      if (!match) continue;
      used.add(match.path);
      out.push({
        id: `${host}::${match.path}`,
        collection,
        host,
        path: match.path,
        outFile: tool.outputName,
        label: tool.name,
        family: "ez",
        stage: "ez_tools",
        rows: 0,
        present: true,
      });
    }
  }
  // Evidence-expansion kinds: surface the mill's canonical CSV output
  // names (verified against public/ftp_5_0.py). rows stays 0 — the demo
  // has no parser for these kinds, so never fabricate a row count.
  // present=true only for `run` stages; queued kinds (pcap/mobile/
  // container) are shown as expected-but-not-produced (present=false).
  const pushNew = (path: string, outFileName: string, label: string, stage: StageId, present: boolean) => {
    out.push({ id: `${host}::${path}::${outFileName}`, collection, host, path, outFile: outFileName, label, family: "evidence", stage, rows: 0, present });
  };
  const firstFile = (pred: (p: string) => boolean) => r.files.find((f) => pred(f.path.replace(/\\/g, "/").toLowerCase()))?.path;
  switch (r.kind) {
    case "email_mailbox": {
      const src = firstFile((p) => /\.(mbox|eml)$/.test(p));
      if (src) { pushNew(src, "email_messages.csv", "Email messages", "email_parse", true); pushNew(src, "email_attachments.csv", "Email attachments", "email_parse", true); }
      break;
    }
    case "browser_artifacts": {
      const src = firstFile((p) => /(^|\/)(history|history\.db|cookies|cookies\.sqlite|places\.sqlite)$/.test(p));
      if (src) { pushNew(src, "browser_history.csv", "Browser history", "browser_sqlite", true); pushNew(src, "browser_downloads.csv", "Browser downloads", "browser_sqlite", true); pushNew(src, "browser_cookies.csv", "Browser cookies", "browser_sqlite", true); }
      break;
    }
    case "identity_logs": {
      const src = firstFile((p) => /\.(json|jsonl|csv)$/.test(p));
      if (src) pushNew(src, "identity_events.csv", "Identity events", "identity_logs", true);
      break;
    }
    case "network_flow": {
      const src = firstFile((p) => /\.(txt|log|csv|json|jsonl|ipfix|nfcapd)$/.test(p));
      if (src) pushNew(src, "network_flows.csv", "Network flows", "network_logs", true);
      break;
    }
    case "zeek": {
      for (const f of r.files) {
        const base = f.path.replace(/\\/g, "/").split("/").pop() ?? "";
        if (/\.log$/i.test(base)) pushNew(f.path, `zeek_${base.replace(/\.log$/i, "")}.csv`, `Zeek ${base.replace(/\.log$/i, "")}`, "network_logs", true);
      }
      break;
    }
    case "database": {
      const src = firstFile((p) => /\.(db|sqlite|db3|sql)$/.test(p));
      if (src) pushNew(src, "database_tables.csv", "Database tables", "database_dump", true);
      break;
    }
    case "network_pcap": {
      const src = firstFile((p) => /\.(pcap|pcapng)$/.test(p));
      if (src) pushNew(src, "pcap_inventory.csv", "PCAP inventory (queued)", "pcap_summary", false);
      break;
    }
    case "mobile_backup": {
      const src = firstFile((p) => /(manifest\.db|info\.plist)$/.test(p));
      if (src) pushNew(src, "mobile_backup_inventory.csv", "Mobile backup inventory (queued)", "mobile_parse", false);
      break;
    }
    case "container_image": {
      const src = firstFile((p) => p === "oci-layout" || p === "index.json" || p === "manifest.json");
      if (src) pushNew(src, "container_inventory.csv", "Container inventory (queued)", "container_inventory", false);
      break;
    }
  }
  return out;
}
