import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/packer-base62/basic",
  suite: "families",
  category: "obfuscator",
  pipeline: [{ tool: "dean-edwards-packer", preset: "base62" }],
  difficulty: "low",
  tags: ["t1-packer","packer","eval","base62"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  mustContain: ["sum="],
  mustNotContain: [/\beval\s*\(/],
  signals: { maxObfuscationSignalsOut: 0 },
});
