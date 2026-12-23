import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { pathToFileURL } from "node:url";

// Tester-facing mill package: VERSION + the shippable mill under public/.
// Explicit allowlist, not "everything under public/": web assets
// (favicon.svg, __grok/ PWA scaffolding), tests, caches and stray files
// must never land in a release zip.
const SHIPPABLE = new Set([".py", ".cmd", ".ps1"]);
const EXACT_FILES = new Set(["requirements.txt"]);

export function isShippable(relPath) {
  const base = relPath.split("/").at(-1);
  if (base.startsWith("test_") && base.endsWith(".py")) return false;
  if (relPath.split("/").includes("__pycache__")) return false;
  if (base.endsWith(".pyc") || base.endsWith(".pyo")) return false;
  if (EXACT_FILES.has(base)) return true;
  return SHIPPABLE.has(base.slice(base.lastIndexOf(".")).toLowerCase());
}

export function collectReleaseFiles(root) {
  const files = [];
  const walk = (dir) => {
    for (const entry of readdirSync(join(root, dir), { withFileTypes: true })) {
      const rel = `${dir}/${entry.name}`;
      if (entry.isDirectory()) walk(rel);
      else if (entry.isFile() && isShippable(rel)) files.push(rel);
    }
  };
  walk("public");
  return files.sort();
}

export function readVersion(root) {
  const version = readFileSync(join(root, "VERSION"), "utf8").trim();
  if (!/^\d+\.\d+\.\d+$/.test(version)) {
    throw new Error(`VERSION is not a plain semver (expected X.Y.Z): ${JSON.stringify(version)}`);
  }
  return version;
}

export function checkVersions(root) {
  const version = readVersion(root);
  const pkg = JSON.parse(readFileSync(join(root, "package.json"), "utf8"));
  if (pkg.version !== version) {
    throw new Error(`version mismatch: package.json has ${pkg.version}, VERSION has ${version}`);
  }
  const caseDb = readFileSync(join(root, "src/lib/ftp/case-db.ts"), "utf8");
  if (!new RegExp(`version:\\s*"${version.replaceAll(".", "\\.")}"`).test(caseDb)) {
    throw new Error(`version mismatch: src/lib/ftp/case-db.ts does not pin version "${version}"`);
  }
  const testVersion = readFileSync(join(root, "public/test_version.py"), "utf8");
  if (!testVersion.includes(`assertEqual(r.stdout.strip(), "${version}")`)) {
    throw new Error(`version mismatch: public/test_version.py does not assert CLI version "${version}"`);
  }
  return version;
}

const ZIP_BUILDER = `
import sys, zipfile
from pathlib import Path
root, archive = Path(sys.argv[1]), sys.argv[2]
with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
    for rel in sys.argv[3:]:
        info = zipfile.ZipInfo(rel, date_time=(1980, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o644 << 16
        z.writestr(info, (root / rel).read_bytes())
`;

export function buildRelease(root = process.cwd()) {
  const version = checkVersions(root);
  const entries = ["VERSION", ...collectReleaseFiles(root)];
  const distDir = join(root, "dist");
  mkdirSync(distDir, { recursive: true });
  const archive = join(distDir, `cgl-${version}.zip`);
  // stdlib-only: Python's zipfile module, fixed timestamps + sorted entries
  // so the same tree always produces the same bytes (and checksum).
  execFileSync("python3", ["-", root, archive, ...entries], {
    input: ZIP_BUILDER,
    stdio: ["pipe", "inherit", "inherit"],
  });
  const hash = createHash("sha256").update(readFileSync(archive)).digest("hex");
  writeFileSync(join(distDir, "SHA256SUMS"), `${hash}  cgl-${version}.zip\n`);
  console.log(relative(root, archive), hash);
  return { version, archive, hash, entries };
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    buildRelease();
  } catch (err) {
    console.error(`release: ${err.message}`);
    process.exit(1);
  }
}
