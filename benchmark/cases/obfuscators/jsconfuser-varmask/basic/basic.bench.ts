import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/jsconfuser-varmask/basic",
  suite: "families",
  category: "obfuscator",
  pipeline: [{ tool: "js-confuser", preset: "variable-masking" }],
  difficulty: "medium",
  tags: ["t4-js-confuser","variable-masking"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  mustNotContain: [/\.\.\.args/, /args\[\d+\]/],
  signals: { maxObfuscationSignalsOut: 0 },
});
