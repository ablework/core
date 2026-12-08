import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/eval-atob-xor/basic",
  suite: "families",
  category: "obfuscator",
  pipeline: [{ tool: "eval-xor-loader", preset: "atob-xor" }],
  difficulty: "low",
  tags: ["t1-packer","eval","atob","xor"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  mustContain: ["xor-unpacked:"],
  mustNotContain: [/\beval\s*\(/],
  signals: { maxObfuscationSignalsOut: 0 },
});
