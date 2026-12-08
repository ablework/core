import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "threats/dynamic-eval-injection/basic",
  suite: "catalog",
  category: "threat",
  provenance: { kind: "wild", source: "synthetic-wild-fixture", capturedAt: "2026-12-02", unsafeToExecute: true },
  pipeline: [{ tool: "rgf-eval", preset: "cwe-94-code-injection" }],
  difficulty: "medium",
  tags: ["wild", "cwe-94", "code-injection"],
  files: { wild: "./sample.wild.js" },
  tier: "static",
  execMode: "static-only",
  mustContain: ["return eval(payload)"],
  mustNotContain: [".constructor("],
});
