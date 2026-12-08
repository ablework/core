import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/javascript-obfuscator/modern-string-obfuscation",
  suite: "corpus",
  category: "obfuscator",
  pipeline: [{ tool: "javascript-obfuscator", preset: "string-obfuscation", options: { seed: 42 } }],
  difficulty: "medium",
  tags: ["corpus", "javascript-obfuscator", "modern", "string-obfuscation"],
  files: {
    ori: "../_shared/src/modern.ori.js",
    proc: "./modern.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  size: { expectSmallerThanProc: true },
});
