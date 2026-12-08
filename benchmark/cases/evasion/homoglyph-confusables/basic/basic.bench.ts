import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "evasion/homoglyph-confusables/basic",
  suite: "catalog",
  category: "evasion",
  pipeline: [{ tool: "unicode-confusable", preset: "cyrillic-homoglyph" }],
  difficulty: "medium",
  tags: ["homoglyph", "confusables", "uts39"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "stdout",
  mustContain: ["admin_u0"],
  mustNotContain: ["а"],
});
