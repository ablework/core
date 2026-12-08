import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/mba-nested-random/basic",
  suite: "families",
  category: "obfuscator",
  pipeline: [{ tool: "mba-simba", preset: "nested-random" }],
  difficulty: "high",
  tags: ["t6-mba-opaque","mba","simba"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  mustNotContain: [/3\s*\*\s*\(x\s*\|/, /2\s*\*\s*\(x\s*\|/],
  signals: { maxObfuscationSignalsOut: 0 },
});
