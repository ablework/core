import { defineBench } from "../../../src/schema";

export default defineBench({
  id: "threats/skimmer-exfil/sample",
  suite: "curated",
  category: "threat",
  provenance: {
    kind: "wild",
    source: "synthetic-wild-fixture",
    capturedAt: "2026-12-02",
    unsafeToExecute: true,
  },
  pipeline: [{ tool: "obfuscator.io", preset: "string-array-rotate" }],
  difficulty: "medium",
  tags: ["wild", "skimmer", "exfil", "string-array", "static-only"],
  files: {
    wild: "./sample.wild.js",
  },
  tier: "static",
  execMode: "static-only",
  mustContain: ["wss://collect.example.invalid/exfil", "document.cookie", "WebSocket"],
  mustNotContain: ["_0x8a1c", "_0x4d1e"],
  size: { expectSmallerThanProc: true },
  complexity: { maxObfuscatedIdsOut: 0, expectObfuscatedIdDrop: true },
  signals: {
    maxObfuscationSignalsOut: 0,
    requireObfuscationDrop: true,
    preserveProcSecuritySignals: true,
    expectedSecurityIds: ["security.websocket"],
  },
});
