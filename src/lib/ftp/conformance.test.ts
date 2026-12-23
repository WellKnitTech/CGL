import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { classifyCollection } from "./classify.ts";
import { planStages } from "./plan.ts";

const cases = JSON.parse(readFileSync(new URL("../../../fixtures/classify-cases.json", import.meta.url), "utf8")) as {
  name: string; paths: string[]; tree: Record<string, string>; kind: string;
  head?: Record<string, string>; foot?: Record<string, string>; flags?: string[];
}[];

for (const c of cases) {
  test(`conformance: ${c.name} -> ${c.kind}`, () => {
    const files = c.paths.map((path) => ({ path, bytes: 1, hidden: false, kind: "file" as const }));
    const { kind, flags } = classifyCollection(files, c.name, c.tree, c.head, c.foot);
    assert.equal(kind, c.kind);
    // Expected flags must be present; unrelated gap flags (no_ash/no_shell)
    // may also fire on pre-existing cases.
    for (const code of c.flags ?? []) assert.ok(flags.some((f) => f.code === code), `missing flag ${code}`);
    const plan = planStages(c.kind as never);
    assert.equal(plan.digest, "run");
    if (c.kind === "disk_image" || c.kind === "memory_image") assert.equal(plan.image_probe, "queued");
    if (c.kind.startsWith("cloud_")) assert.equal(plan.cloud_jsonl, "run");
  });
}
