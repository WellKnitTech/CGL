import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { test } from "node:test";
import { checkVersions, collectReleaseFiles, isShippable } from "./release.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const REQUIRED = [
  "VERSION",
  "public/ftp_5_0.py",
  "public/ftp_windows.py",
  "public/ftp_linux.py",
  "public/cgl.cmd",
];

test("isShippable excludes tests, caches and web assets", () => {
  for (const bad of [
    "public/test_version.py",
    "public/ftp_win/__pycache__/ez.cpython-314.pyc",
    "public/__grok/install/styles.css",
    "public/favicon.svg",
    "public/notes.txt",
  ]) assert.equal(isShippable(bad), false, bad);
  for (const good of [
    "public/ftp_5_0.py",
    "public/ftp_win/ez.py",
    "public/cgl.cmd",
    "public/cgl.ps1",
    "public/requirements.txt",
  ]) assert.equal(isShippable(good), true, good);
});

test("collectReleaseFiles on the real tree has required entry points and no tests/caches", () => {
  const files = collectReleaseFiles(ROOT);
  for (const req of REQUIRED.slice(1)) assert.ok(files.includes(req), req);
  assert.ok(!files.some((f) => /(^|\/)test_.*\.py$|__pycache__|\.pyc$/.test(f)), files.join(","));
});

test("versions agree on the real tree", () => {
  assert.equal(checkVersions(ROOT), "5.2.0");
});

test("version mismatch fails loudly", () => {
  const root = mkdtempSync(join(tmpdir(), "release-mismatch-"));
  cpSync(join(ROOT, "VERSION"), join(root, "VERSION"));
  writeFileSync(join(root, "package.json"), JSON.stringify({ version: "9.9.9" }));
  assert.throws(() => checkVersions(root), /version mismatch: package\.json/);
});

test("build produces a zip with expected entries and a matching SHA256SUMS", () => {
  const root = mkdtempSync(join(tmpdir(), "release-fixture-"));
  // Minimal fixture tree mirroring the version-check inputs.
  writeFileSync(join(root, "VERSION"), "5.1.1\n");
  writeFileSync(join(root, "package.json"), JSON.stringify({ version: "5.1.1" }));
  mkdirSync(join(root, "src/lib/ftp"), { recursive: true });
  writeFileSync(join(root, "src/lib/ftp/case-db.ts"), 'export const v = { version: "5.1.1" };\n');
  mkdirSync(join(root, "public/ftp_win/__pycache__"), { recursive: true });
  mkdirSync(join(root, "public/__grok"), { recursive: true });
  for (const [rel, body] of [
    ["public/ftp_5_0.py", "# mill\n"],
    ["public/ftp_windows.py", "# windows\n"],
    ["public/ftp_linux.py", "# linux\n"],
    ["public/cgl.cmd", "@echo off\n"],
    ["public/test_version.py", 'r.stdout.strip(), "5.1.1")\n'],
    ["public/ftp_win/ez.py", "# ez\n"],
    ["public/ftp_win/__pycache__/ez.cpython-314.pyc", "cache"],
    ["public/__grok/x.css", "web"],
  ]) writeFileSync(join(root, rel), body);
  // test_version.py assertion shape checked by checkVersions:
  writeFileSync(
    join(root, "public/test_version.py"),
    'self.assertEqual(r.stdout.strip(), "5.1.1")\n',
  );

  const run = spawnSync("node", [join(ROOT, "scripts/release.mjs")], { cwd: root, encoding: "utf8" });
  assert.equal(run.status, 0, run.stderr);
  const zip = join(root, "dist/cgl-5.1.1.zip");
  const listing = execFileSync("python3", ["-m", "zipfile", "-l", zip], { encoding: "utf8" });
  for (const req of REQUIRED) assert.match(listing, new RegExp(req.replaceAll("/", "\\/")));
  assert.doesNotMatch(listing, /test_|__pycache__|__grok|\.pyc/);
  assert.match(listing, /public\/ftp_win\/ez\.py/);
  const hash = createHash("sha256").update(readFileSync(zip)).digest("hex");
  assert.equal(readFileSync(join(root, "dist/SHA256SUMS"), "utf8"), `${hash}  cgl-5.1.1.zip\n`);
  // Reproducible: second build yields identical bytes.
  const run2 = spawnSync("node", [join(ROOT, "scripts/release.mjs")], { cwd: root, encoding: "utf8" });
  assert.equal(run2.status, 0, run2.stderr);
  assert.equal(createHash("sha256").update(readFileSync(zip)).digest("hex"), hash);
});
