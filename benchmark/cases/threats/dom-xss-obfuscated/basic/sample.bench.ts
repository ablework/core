import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "threats/dom-xss-obfuscated/basic",
  suite: "catalog",
  category: "threat",
  provenance: { kind: "wild", source: "synthetic-wild-fixture", capturedAt: "2026-12-02", unsafeToExecute: true },
  pipeline: [{ tool: "obfuscated-threat", preset: "cwe-79-dom-xss" }],
  difficulty: "low",
  tags: ["wild", "cwe-79", "dom-xss"],
  files: { wild: "./sample.wild.js" },
  tier: "static",
  execMode: "static-only",
  mustContain: [".innerHTML", "getElementById", "location"],
  mustNotContain: ["_t"],
});
