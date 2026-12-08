import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "evasion/vendor-splice/basic",
  suite: "catalog",
  category: "evasion",
  provenance: { kind: "wild", source: "synthetic-wild-fixture", capturedAt: "2026-12-02", unsafeToExecute: true },
  pipeline: [{ tool: "vendor-splice", preset: "eof-atob-eval" }],
  difficulty: "medium",
  tags: ["wild", "vendor-splice", "atob"],
  files: { wild: "./sample.wild.js" },
  tier: "static",
  execMode: "static-only",
  mustContain: ["https://drop.example.invalid/collect", "document.cookie"],
  mustNotContain: ["atob("],
});
