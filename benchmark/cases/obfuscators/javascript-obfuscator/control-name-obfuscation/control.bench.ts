import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/javascript-obfuscator/control-name-obfuscation",
  suite: "corpus",
  category: "obfuscator",
  pipeline: [{ tool: "javascript-obfuscator", preset: "name-obfuscation", options: { seed: 42 } }],
  difficulty: "medium",
  tags: ["corpus", "javascript-obfuscator", "control", "name-obfuscation"],
  files: {
    ori: "../_shared/src/control.ori.js",
    proc: "./control.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  size: { expectSmallerThanProc: true },
});
