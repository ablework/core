import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/jscrush/basic",
  suite: "catalog",
  category: "obfuscator",
  pipeline: [{ tool: "jscrush", preset: "delimiter-split-join" }],
  difficulty: "medium",
  tags: ["jscrush", "packer", "eval"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "stdout",
  mustContain: ["crush_hello crush_hello"],
  mustNotContain: ["eval("],
});
