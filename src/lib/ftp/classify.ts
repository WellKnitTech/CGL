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
