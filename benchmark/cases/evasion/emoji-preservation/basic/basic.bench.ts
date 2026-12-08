import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "evasion/emoji-preservation/basic",
  suite: "catalog",
  category: "evasion",
  pipeline: [{ tool: "benign-unicode", preset: "emoji-vs16" }],
  difficulty: "low",
  tags: ["emoji", "false-positive-guard", "unicode"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
});
