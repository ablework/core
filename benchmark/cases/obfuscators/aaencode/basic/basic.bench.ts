import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/aaencode/basic",
  suite: "families",
  category: "obfuscator",
  pipeline: [{ tool: "aaencode", preset: "kaomoji" }],
  difficulty: "low",
  tags: ["t2-esoteric","esolang","aaencode"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  mustContain: ["aa-ok:"],
  mustNotContain: ["Function("],
  signals: { maxObfuscationSignalsOut: 0 },
});
