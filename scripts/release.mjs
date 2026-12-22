import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
const version = readFileSync("VERSION", "utf8").trim();
const dist = `dist/cgl-${version}.zip`;
mkdirSync("dist", { recursive: true });
const files = readdirSync("public", { recursive: true, withFileTypes: true })
  .filter((e) => e.isFile()).map((e) => join("public", e.parentPath ? `${e.parentPath}/` : "", e.name));
execFileSync("python3", ["-m", "zipfile", "-c", dist, "VERSION", ...files], { stdio: "inherit" });
const hash = createHash("sha256").update(readFileSync(dist)).digest("hex");
writeFileSync("dist/SHA256SUMS", `${hash}  cgl-${version}.zip\n`);
console.log(dist, hash);
