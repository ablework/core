import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/javascript-obfuscator/json-string-base64",
  suite: "corpus",
  category: "obfuscator",
  pipeline: [{ tool: "javascript-obfuscator", preset: "string-base64", options: { seed: 42 } }],
  difficulty: "medium",
  tags: ["corpus", "javascript-obfuscator", "json", "string-base64"],
  files: {
    ori: "../_shared/src/json.ori.js",
    proc: "./json.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  size: { expectSmallerThanProc: true },
});
