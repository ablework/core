import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/exception-cff/basic",
  suite: "families",
  category: "obfuscator",
  pipeline: [{ tool: "cff", preset: "try-catch-throw" }],
  difficulty: "high",
  tags: ["t5-stateful-cff","cff","exception"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  mustNotContain: [/\bswitch\s*\(\s*s\s*\)/, /\bthrow\s+2\b/],
  signals: { maxObfuscationSignalsOut: 0 },
});
