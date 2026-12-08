import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/caesar-plus/basic",
  suite: "catalog",
  category: "obfuscator",
  pipeline: [{ tool: "caesar-plus", preset: "shift-3" }],
  difficulty: "medium",
  tags: ["caesar-plus", "shift", "eval"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "stdout",
  mustContain: ["caesar_ok"],
  mustNotContain: ["eval("],
});
