import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/javascript-obfuscator/json-combined",
  suite: "corpus",
  category: "obfuscator",
  pipeline: [{ tool: "javascript-obfuscator", preset: "combined", options: { seed: 42 } }],
  difficulty: "high",
  tags: ["corpus", "javascript-obfuscator", "json", "combined"],
  files: {
    ori: "../_shared/src/json.ori.js",
    proc: "./json.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  size: { expectSmallerThanProc: true },
});
