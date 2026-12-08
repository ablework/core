import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/packer-base36/basic",
  suite: "families",
  category: "obfuscator",
  pipeline: [{ tool: "dean-edwards-packer", preset: "base36" }],
  difficulty: "low",
  tags: ["t1-packer", "packer", "eval", "base36"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  mustContain: ["sum="],
  mustNotContain: [/\beval\s*\(/],
  size: { expectSmallerThanProc: true },
  signals: { maxObfuscationSignalsOut: 0 },
});
