import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/javascript-obfuscator/opaque-code-compact",
  suite: "corpus",
  category: "obfuscator",
  pipeline: [{ tool: "javascript-obfuscator", preset: "code-compact", options: { seed: 42 } }],
  difficulty: "medium",
  tags: ["corpus", "javascript-obfuscator", "opaque", "code-compact"],
  files: {
    ori: "../_shared/src/opaque.ori.js",
    proc: "./opaque.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  size: { expectSmallerThanProc: true },
});
