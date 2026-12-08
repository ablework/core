import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/javascript-obfuscator/reverse-combined",
  suite: "corpus",
  category: "obfuscator",
  pipeline: [{ tool: "javascript-obfuscator", preset: "combined", options: { seed: 42 } }],
  difficulty: "high",
  tags: ["corpus", "javascript-obfuscator", "reverse", "combined"],
  files: {
    ori: "../_shared/src/reverse.ori.js",
    proc: "./reverse.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  size: { expectSmallerThanProc: true },
});
