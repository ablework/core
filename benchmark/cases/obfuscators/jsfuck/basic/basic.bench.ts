import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/jsfuck/basic",
  suite: "families",
  category: "obfuscator",
  pipeline: [{ tool: "jsfuck", preset: "6-char" }],
  difficulty: "trivial",
  tags: ["t2-esoteric", "esolang", "jsfuck", "coercion"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  mustContain: ["console.log(42)"],
  mustNotContain: ["constructor", "![ ]"],
  size: { expectSmallerThanProc: true, maxRatioVsProc: 0.1 },
  signals: { maxObfuscationSignalsOut: 0 },
});
