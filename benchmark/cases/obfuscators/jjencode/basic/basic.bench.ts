import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/jjencode/basic",
  suite: "families",
  category: "obfuscator",
  pipeline: [{ tool: "jjencode", preset: "default" }],
  difficulty: "medium",
  tags: ["t2-esoteric","esolang","jjencode"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  mustContain: ["jj-ok:"],
  mustNotContain: ["___"],
  signals: { maxObfuscationSignalsOut: 0 },
});
