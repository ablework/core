import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/jsconfuser-calc-global/basic",
  suite: "families",
  category: "obfuscator",
  pipeline: [{ tool: "js-confuser", preset: "calculator-global-concealing" }],
  difficulty: "medium",
  tags: ["t4-js-confuser","calculator","global-concealing"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  mustNotContain: [/_calc\s*\(/, /_glob\s*\(/],
  signals: { maxObfuscationSignalsOut: 0 },
});
