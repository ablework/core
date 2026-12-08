import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/unicode-invisible/basic",
  suite: "families",
  category: "obfuscator",
  pipeline: [{ tool: "unicode-ident", preset: "zwsp-hangul" }],
  difficulty: "low",
  tags: ["t2-esoteric","unicode","invisible-identifiers"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  mustNotContain: [/[\u200B-\u200D\u3164\uFFA0]|\\u[0-9a-fA-F]{4}/],
  signals: { maxObfuscationSignalsOut: 0 },
});
