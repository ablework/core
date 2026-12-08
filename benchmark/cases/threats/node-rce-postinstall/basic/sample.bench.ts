import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "threats/node-rce-postinstall/basic",
  suite: "catalog",
  category: "threat",
  provenance: { kind: "wild", source: "synthetic-wild-fixture", capturedAt: "2026-12-02", unsafeToExecute: true },
  pipeline: [{ tool: "npm-postinstall", preset: "cwe-78-rce" }],
  difficulty: "medium",
  tags: ["wild", "cwe-78", "command-injection", "postinstall"],
  files: { wild: "./sample.wild.js" },
  tier: "static",
  execMode: "static-only",
  mustContain: ["child_process", "execSync", "https://evil.example.invalid/s.sh"],
  mustNotContain: ["atob("],
});
