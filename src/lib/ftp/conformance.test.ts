import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { classifyCollection } from "./classify.ts";
import { planStages } from "./plan.ts";

const cases = JSON.parse(readFileSync(new URL("../../../fixtures/classify-cases.json", import.meta.url), "utf8")) as {
  name: string; paths: string[]; tree: Record<string, string>; kind: string;
}[];

for (const c of cases) {
  test(`conformance: ${c.name} -> ${c.kind}`, () => {
    const files = c.paths.map((path) => ({ path, bytes: 1, hidden: false, kind: "file" as const }));
    const { kind } = classifyCollection(files, c.name, c.tree);
    assert.equal(kind, c.kind);
    assert.equal(planStages(c.kind as never).digest, "run");
  });
}
