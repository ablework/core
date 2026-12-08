import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/javascript-obfuscator/regexp-self-defending",
  suite: "corpus",
  category: "obfuscator",
  pipeline: [{ tool: "javascript-obfuscator", preset: "self-defending", options: { seed: 42 } }],
  difficulty: "high",
  tags: ["corpus", "javascript-obfuscator", "regexp", "self-defending"],
  files: {
    ori: "../_shared/src/regexp.ori.js",
    proc: "./regexp.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  size: { expectSmallerThanProc: true },
});
