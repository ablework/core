import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "evasion/alias-api-masking/basic",
  suite: "catalog",
  category: "evasion",
  provenance: { kind: "wild", source: "synthetic-wild-fixture", capturedAt: "2026-12-02", unsafeToExecute: true },
  pipeline: [{ tool: "alias-masking", preset: "computed-globalthis" }],
  difficulty: "medium",
  tags: ["wild", "alias-masking", "computed-member"],
  files: { wild: "./sample.wild.js" },
  tier: "static",
  execMode: "static-only",
  mustContain: ["https://exfil.example.invalid/p", "document.cookie"],
  mustNotContain: ["_0x1f"],
});
