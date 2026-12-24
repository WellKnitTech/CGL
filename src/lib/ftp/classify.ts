import type { CollectionKind, FileNode } from "./types";

const SYN = new Set([".synoconndb", "synoconndb", ".synosysdb", "synosysdb", ".synosyslogdb", "synosyslogdb"]);
const ESX = ["vmkernel.log", "hostd.log", "shell.log"];
// Magic signatures, latin1-decoded first bytes (see ftp_5_0.py MAGIC —
// verified against upstream docs; AFF4 is a ZIP container, gated by ext).
const MAGIC: Record<string, [string, CollectionKind]> = {
  ".e01": ["EVF\t\r\n\xff\x00", "disk_image"],
  ".ex01": ["EVF\t\r\n\xff\x00", "disk_image"],
  ".aff": ["AFF\x00", "disk_image"],
  ".aff4": ["PK\x03\x04", "disk_image"],
  ".vhdx": ["vhdxfile", "disk_image"],
  ".qcow2": ["QFI\xfb", "disk_image"],
  ".vdi": ["<<< Oracle VM VirtualBox Disk Image >>>", "disk_image"],
  ".vmdk": ["KDMV", "disk_image"],
  ".lime": ["EMiL", "memory_image"],
  ".dmp": ["PAGE", "memory_image"],
  ".vrz": ["PK\x03\x04", "velo_offline"],
};
const FOOTER_MAGIC: Record<string, [string, CollectionKind]> = {
  ".vhd": ["conectix", "disk_image"],
  ".dmg": ["koly", "disk_image"],
};
const RAW_DISK = new Set([".raw", ".dd", ".img"]);
const MEMORY_EXT = new Set([".mem", ".vmem", ".dmp"]);
const CLOUD_SHAPES: [CollectionKind, string[]][] = [
  ["cloud_aws", ['"Records"']],
  ["cloud_gcp", ['"protoPayload"']],
  ["cloud_azure", ['"operationName"']],
  ["cloud_m365", ['"UnifiedAuditLog"', '"Operation"']],
];
const extOf = (p: string) => p.slice(p.lastIndexOf(".")).toLowerCase();
type Flag = { code: string; severity: "info" | "warn" | "gap"; message: string };
const flag = (code: string, message: string): Flag => ({ code, severity: "gap", message });

// R2 evidence-expansion detection stubs (docs/evidence-expansion-spec.md).
// Magic first, shape second; parsers are queued, not implemented here.
function detectNewMagic(probe: string, basename: string, ext: string): { kind: CollectionKind; flags: Flag[] } | null {
  if (probe.startsWith("\x0a\x0d\x0d\x0a") && probe.slice(8, 12) === "\x1a\x2b\x3c\x4d") return { kind: "network_pcap", flags: [] };
  if (["\xd4\xc3\xb2\xa1", "\xa1\xb2\xc3\xd4", "\x4d\x3c\xb2\xa1", "\xa1\xb2\x3c\x4d"].some((s) => probe.startsWith(s))) return { kind: "network_pcap", flags: [] };
  if (probe.startsWith("\x21\x22SD\x42\x43\x00\x00") || probe.startsWith("\x21\x22SD\x42\x43\x00\x01")) return { kind: "email_mailbox", flags: [] };
  if (probe.startsWith("\xf3\x26\x89\x4e")) return { kind: "email_mailbox", flags: [] };
  if (probe.startsWith("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")) return { kind: "email_mailbox", flags: [] };
  if (probe.startsWith("SQLite format 3\x00")) {
  // Browser DBs: History/Cookies (Chromium/Edge), places.sqlite /
  // cookies.sqlite (Firefox), History.db (Safari). Login Data / Web Data /
  // key4.db are deliberately excluded — they fall through to database.
  if (["history", "history.db", "cookies", "cookies.sqlite", "places.sqlite"].includes(basename)) return { kind: "browser_artifacts", flags: [flag("probe_required", "SQLite header + browser basename; table probe required before parsing.")] };
    if (basename === "manifest.db" || SYN.has(basename) || (basename.replace(/^\./, "").startsWith("syn") && basename.replace(/^\./, "").endsWith("db"))) return null; // iOS pair / Synology claim it
    return { kind: "database", flags: [flag("probe_required", "Generic SQLite; schema probe required before parsing.")] };
  }
  if (probe.startsWith("ANDROID BACKUP\n")) {
    return { kind: "mobile_backup", flags: probe.includes("AES-256") ? [flag("encrypted_backup", "Encrypted Android backup; flag only, do not decrypt.")] : [] };
  }
  if (ext === ".ipfix" && probe.startsWith("\x00\x0a")) return { kind: "network_flow", flags: [] };
  if (ext === ".nfcapd" && (probe.startsWith("\x00\x05") || probe.startsWith("\x00\x09"))) return { kind: "network_flow", flags: [] };
  return null;
}
function detectNewShape(content: string): CollectionKind | null {
  const first = content.split("\n");
  const firstLine = first[0] ?? "";
  // Identity CSV exports: header shape wins over cloud_* CSV headers.
  if (firstLine.includes(",") && !firstLine.trimStart().startsWith("{") && !firstLine.trimStart().startsWith("[")) {
    const low = firstLine.toLowerCase();
    if ((low.includes("eventtype") && low.includes("published") && low.includes("actor"))
      || (low.includes("activitydisplayname") && low.includes("initiatedby"))
      || (low.includes("time") && low.includes("actor") && low.includes("events"))) return "identity_logs";
  }
  if (content.includes("#separator") && content.includes("#fields")) return "zeek";
  if (content.includes('"x-zeek"')) return "zeek";
  if (/^[2345] \S+ \S+ \S+ \S+ \d+ \d+ \d+ \d+ \d+ \d+ \d+ (ACCEPT|REJECT|OK|NODATA)/.test(firstLine)) return "network_flow";
  if (firstLine.startsWith("From:") && content.includes("Subject:")) return "email_mailbox";
  if (firstLine.startsWith("From ")) return "email_mailbox";
  if (content.includes('"eventType"') && content.includes('"published"') && content.includes('"actor"')) return "identity_logs";
  if (content.includes('"actor"') && content.includes('"events"') && content.includes('"time"')) return "identity_logs";
  if (content.includes('"initiatedBy"') && content.includes('"operationName"')) return "identity_logs";
  if (firstLine.startsWith("-- MySQL dump") || firstLine.startsWith("-- PostgreSQL database dump")) return "database";
  const firstNonEmpty = first.find((l) => l.trim()) ?? "";
  if (firstNonEmpty.startsWith("CREATE TABLE")) return "database";
  return null;
}
function detectNewPaths(paths: string[], tree: Record<string, string>): { kind: CollectionKind; flags: Flag[] } | null {
  const base = (p: string) => p.split("/").pop() ?? "";
  if (paths.some((p) => base(p) === "manifest.db") && paths.some((p) => base(p) === "info.plist")) {
    const plist = Object.entries(tree).find(([p]) => base(p.toLowerCase()) === "manifest.plist")?.[1] ?? "";
    return { kind: "mobile_backup", flags: plist.includes("IsEncrypted") && plist.includes("<true/>") ? [flag("encrypted_backup", "Encrypted iOS backup; flag only, do not decrypt.")] : [] };
  }
  if (paths.some((p) => base(p) === "oci-layout") && paths.some((p) => base(p) === "index.json")) return { kind: "container_image", flags: [] };
  const manifest = Object.entries(tree).find(([p]) => p.replace(/\\/g, "/").toLowerCase() === "manifest.json")?.[1] ?? "";
  if (manifest.includes('"Config"') && manifest.includes('"RepoTags"')) return { kind: "container_image", flags: [] };
  return null;
}

export function classifyCollection(
  files: FileNode[],
  archiveName: string,
  tree: Record<string, string>,
  head?: Record<string, string>,
  foot?: Record<string, string>,
): { kind: CollectionKind; flags: { code: string; severity: "info" | "warn" | "gap"; message: string }[] } {
  const paths = files.map((f) => f.path.replace(/\\/g, "/").toLowerCase());
  const name = archiveName.toLowerCase();
  const flags: { code: string; severity: "info" | "warn" | "gap"; message: string }[] = [];

  // Magic first (probe bytes keyed by path, latin1), footer second, then
  // extension-only kinds — raw/memory files have no magic to confirm.
  const headLc = Object.fromEntries(Object.entries(head ?? {}).map(([k, v]) => [k.toLowerCase(), v]));
  const footLc = Object.fromEntries(Object.entries(foot ?? {}).map(([k, v]) => [k.toLowerCase(), v]));
  for (const p of paths) {
    const ext = extOf(p);
    const probe = headLc[p] ?? headLc[p.split("/").pop() ?? ""];
    const hasVeloPaths = paths.some((q) => q.includes("/results/") && q.endsWith(".json")) || paths.some((q) => q.endsWith("collection.json"));
    if (probe !== undefined && !hasVeloPaths) {
      const hit = detectNewMagic(probe, p.split("/").pop() ?? "", ext);
      if (hit) return hit;
    }
    if (!hasVeloPaths) {
      if ((ext === ".pcap" || ext === ".pcapng") && !(probe !== undefined && detectNewMagic(probe, p.split("/").pop() ?? "", ext))) return { kind: "network_pcap", flags: [flag("pcap_probe_required", "Capture extension only; header probe required.")] };
      if (ext === ".ab" && !(probe !== undefined && probe.startsWith("ANDROID BACKUP\n"))) return { kind: "mobile_backup", flags: [flag("probe_required", "Android backup extension only; header probe required.")] };
      if ([".pst", ".ost", ".msg", ".edb"].includes(ext) && !(probe !== undefined && detectNewMagic(probe, p.split("/").pop() ?? "", ext))) return { kind: "email_mailbox", flags: [flag("probe_required", "Mailbox extension only; magic probe required.")] };
      if ((ext === ".ipfix" || ext === ".nfcapd") && !(probe !== undefined && detectNewMagic(probe, p.split("/").pop() ?? "", ext))) return { kind: "network_flow", flags: [flag("probe_required", "Flow extension only; header probe required.")] };
      if ((ext === ".db" || ext === ".sqlite" || ext === ".db3") && probe !== undefined && !probe.startsWith("SQLite format 3\x00")) return { kind: "database", flags: [flag("encrypted_database", "Database header mismatch; encrypted or unparseable, do not decrypt.")] };
    }
    if (probe !== undefined) {
      for (const [e, [sig, kind]] of Object.entries(MAGIC)) {
        if (sig === "PK\x03\x04" && e !== ext) continue; // ZIP-container sigs are ext-gated
        if (probe.startsWith(sig)) return { kind, flags };
      }
    }
    const fm = FOOTER_MAGIC[ext];
    if (fm && (footLc[p] ?? footLc[p.split("/").pop() ?? ""] ?? "").startsWith(fm[0])) {
      return { kind: fm[1], flags };
    }
    if (RAW_DISK.has(ext)) {
      flags.push({ code: "image_probe_required", severity: "gap", message: "Raw image has no magic; worker must probe (img_stat) before classifying disk vs memory." });
      return { kind: "disk_image", flags };
    }
    if (MEMORY_EXT.has(ext)) {
      flags.push({ code: "image_probe_required", severity: "gap", message: "Memory dump has no confirming magic; worker must probe (vol) before analysis." });
      return { kind: "memory_image", flags };
    }
    if (ext === ".vrz") return { kind: "velo_offline", flags };
  }

  const uacEntry = Object.entries(tree).find(([p]) => p.replace(/\\/g, "/").toLowerCase().endsWith("uac.log"));
  let osLine = "";
  if (uacEntry) {
    const m = uacEntry[1].match(/^os:\s*(\S+)/im);
    if (m) osLine = m[1].toLowerCase();
  }
  const uname = Object.entries(tree).find(([p]) => p.toLowerCase().includes("uname"));
  const unameTxt = (uname?.[1] ?? "").toLowerCase();

  const hasUac = paths.some((p) => p.endsWith("uac.log")) || name.startsWith("uac-") || name.includes("uac-");
  const hasVelo =
    paths.some((p) => p.includes("/results/") && p.endsWith(".json")) ||
    paths.some((p) => p.endsWith("collection.json"));
  const hasSyn = paths.some((p) => p.includes("synolog")) || paths.some((p) => SYN.has(p.split("/").pop() ?? "")) || paths.some((p) => /^\.?((?:synodrive|synopostgres)[a-z0-9]*|syn[a-z0-9]*db)(_.*)?\.csv$/i.test(p.split("/").pop() ?? ""));
  const hasEsx =
    paths.some((p) => ESX.some((e) => p.endsWith(e))) || name.includes("-esxi-") || osLine === "esxi";
  const hasMac =
    ["darwin", "macos", "osx"].includes(osLine) ||
    unameTxt.startsWith("darwin") ||
    name.includes("-macos-") ||
    name.includes("-darwin-") ||
    paths.some((p) => p.includes("/private/var/log") || p.includes("/library/logs"));
  const hasUnix =
    ["freebsd", "openbsd", "netbsd", "solaris", "sunos", "aix", "netscaler"].includes(osLine) ||
    unameTxt.startsWith("freebsd") ||
    unameTxt.startsWith("openbsd") ||
    paths.some((p) => p.includes("/var/adm/"));

  let kind: CollectionKind = "unknown";
  if (hasUac || hasSyn || (hasEsx && !hasVelo)) {
    if (hasSyn) kind = "uac_synology";
    else if (hasEsx) kind = "uac_esxi";
    else if (hasMac) kind = "uac_macos";
    else if (hasUnix) kind = "uac_unix";
    else kind = "uac_linux";
  } else if (hasMac && !hasVelo) kind = "uac_macos";
  else if (hasUnix && !hasVelo) kind = "uac_unix";
  else if (hasVelo) kind = "velo_windows";
  else if (name.endsWith(".vrz") || name.includes(".vrz")) kind = "velo_offline";
  else if (paths.some((p) => /\.(evtx|reg|lnk|prefetch)$/.test(p) || ["$mft", "ntuser.dat", "sam", "security", "software", "system", "default", "user.dat"].includes(p.split("/").pop() ?? "") || p.includes("/windows/system32/"))) {
    kind = "velo_files";
  } else {
    // R2 evidence-expansion: magic from tree content (demo trees carry the
    // file's leading bytes as text; head/foot probes cover real files),
    // then path pairs, then shape markers (identity before cloud shapes
    // so initiatedBy wins over cloud_azure).
    for (const [p, content] of Object.entries(tree)) {
      const hit = detectNewMagic(content, (p.split("/").pop() ?? "").toLowerCase(), extOf(p));
      if (hit) return hit;
    }
    const newHit = detectNewPaths(paths, tree);
    if (newHit) return newHit;
    for (const [p, content] of Object.entries(tree)) {
      const hit = detectNewShape(content);
      if (hit) return { kind: hit, flags: [] };
    }
    if (paths.some((p) => p.endsWith(".sql"))) return { kind: "database", flags: [flag("probe_required", "SQL dump extension only; header probe required.")] };
    // Cloud logs: shape (JSON envelope markers in tree content), not extension.
    // CloudTrail JSONL has no "Records" envelope: eventSource+eventName
    // identifies it (mirrors _detect_from_text in public/ftp_5_0.py).
    for (const [p, content] of Object.entries(tree)) {
      if (!/\.(json|jsonl)$/i.test(p)) continue;
      if (content.includes('"eventSource"') && content.includes('"eventName"')) kind = "cloud_aws";
      else for (const [cloudKind, markers] of CLOUD_SHAPES) {
        if (markers.some((m) => content.includes(m))) { kind = cloudKind; break; }
      }
      if (kind !== "unknown") break;
    }
  }

  if (kind === "uac_synology" && !paths.some((p) => p.includes(".ash_history") || p.includes(".bash_history"))) {
    flags.push({
      code: "no_ash",
      severity: "gap",
      message: "Synology profile with no /root/.ash_history or .bash_history.",
    });
  }
  if (kind === "uac_esxi" && !paths.some((p) => p.endsWith("shell.log"))) {
    flags.push({
      code: "no_shell",
      severity: "gap",
      message: "shell.log missing — ESXi Shell commands will not be visible.",
    });
  }
  return { kind, flags };
}
