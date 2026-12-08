import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/stateful-cff-branch/basic",
  suite: "families",
  category: "obfuscator",
  pipeline: [{ tool: "cff", preset: "stateful-switch-branch" }],
  difficulty: "high",
  tags: ["t5-stateful-cff","cff","switch-while"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  mustNotContain: [/\bswitch\s*\(\s*state\s*\)/],
  signals: { maxObfuscationSignalsOut: 0 },
});
