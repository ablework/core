import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/mba-linear/multi",
  suite: "families",
  category: "obfuscator",
  pipeline: [{ tool: "mba", preset: "linear-multi-identity" }],
  difficulty: "medium",
  tags: ["t6-mba-opaque","mba","int32"],
  files: {
    ori: "./multi.ori.js",
    proc: "./multi.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  mustNotContain: [/\^\s*y\)\s*\+\s*2\s*\*/, /\|\s*y\)\s*\+\s*\(x\s*&/],
  signals: { maxObfuscationSignalsOut: 0 },
});
