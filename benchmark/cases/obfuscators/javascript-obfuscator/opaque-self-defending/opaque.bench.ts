import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/javascript-obfuscator/opaque-self-defending",
  suite: "corpus",
  category: "obfuscator",
  pipeline: [{ tool: "javascript-obfuscator", preset: "self-defending", options: { seed: 42 } }],
  difficulty: "high",
  tags: ["corpus", "javascript-obfuscator", "opaque", "self-defending"],
  files: {
    ori: "../_shared/src/opaque.ori.js",
    proc: "./opaque.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  size: { expectSmallerThanProc: true },
});
