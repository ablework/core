import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "threats/hardcoded-secret-hidden/basic",
  suite: "catalog",
  category: "threat",
  provenance: { kind: "wild", source: "synthetic-wild-fixture", capturedAt: "2026-12-02", unsafeToExecute: true },
  pipeline: [{ tool: "secret-concealment", preset: "cwe-798-split-atob" }],
  difficulty: "low",
  tags: ["wild", "cwe-798", "hardcoded-secret"],
  files: { wild: "./sample.wild.js" },
  tier: "static",
  execMode: "static-only",
  mustContain: ["Bearer sk_live_9900aabbcc112233"],
  mustNotContain: ["atob("],
});
