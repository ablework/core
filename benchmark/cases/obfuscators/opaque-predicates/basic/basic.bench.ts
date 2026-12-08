import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/opaque-predicates/basic",
  suite: "families",
  category: "obfuscator",
  pipeline: [{ tool: "opaque-predicate", preset: "mod2-typeof-bitwise" }],
  difficulty: "high",
  tags: ["t6-mba-opaque","opaque-predicate","smt","domain"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  mustNotContain: ["999", "888", "777"],
  signals: { maxObfuscationSignalsOut: 0 },
});
