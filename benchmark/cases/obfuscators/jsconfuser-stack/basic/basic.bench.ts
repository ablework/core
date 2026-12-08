import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/jsconfuser-stack/basic",
  suite: "families",
  category: "obfuscator",
  pipeline: [{ tool: "js-confuser", preset: "stack-array" }],
  difficulty: "medium",
  tags: ["t4-js-confuser","stack-array"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  mustNotContain: [/_s\[\d+\]/],
  signals: { maxObfuscationSignalsOut: 0 },
});
