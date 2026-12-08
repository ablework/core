import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/jsconfuser-rgf/basic",
  suite: "families",
  category: "obfuscator",
  pipeline: [{ tool: "js-confuser", preset: "rgf" }],
  difficulty: "medium",
  tags: ["t4-js-confuser","rgf","new-function"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  signals: { maxObfuscationSignalsOut: 0 },
});
