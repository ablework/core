import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/stateful-cff-loop/basic",
  suite: "families",
  category: "obfuscator",
  pipeline: [{ tool: "cff", preset: "stateful-switch-loop" }],
  difficulty: "high",
  tags: ["t5-stateful-cff","cff","loop"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  mustNotContain: [/\bswitch\s*\(\s*st\s*\)/],
  signals: { maxObfuscationSignalsOut: 0 },
});
