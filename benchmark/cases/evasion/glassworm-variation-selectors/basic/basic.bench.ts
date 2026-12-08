import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "evasion/glassworm-variation-selectors/basic",
  suite: "catalog",
  category: "evasion",
  pipeline: [{ tool: "glassworm", preset: "variation-selector-stego" }],
  difficulty: "frontier",
  tags: ["glassworm", "unicode-stego", "variation-selectors"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "stdout",
  mustContain: ['console.log("glassworm_unpacked")'],
  mustNotContain: ["codePointAt"],
});
