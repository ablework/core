import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/eval-2layer/basic",
  suite: "families",
  category: "obfuscator",
  pipeline: [{ tool: "dean-edwards-packer", preset: "2layer-atob" }],
  difficulty: "medium",
  tags: ["t1-packer","eval","packer","base62","atob"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  mustContain: ["two-layer-ok:"],
  mustNotContain: [/\beval\s*\(/],
  signals: { maxObfuscationSignalsOut: 0 },
});
