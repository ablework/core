import { defineBench } from "../../../../src/schema";

// Target once write-once propagation feeds keyed decoder calls: mustContain: ['"deviceorientation"', '"webdriver"'], mustNotContain: ["nv("]
export default defineBench({
  id: "commercial/castle/keyed-string-decoder",
  suite: "commercial",
  category: "obfuscator",
  pipeline: [{ tool: "castle", preset: "keyed-string-decoder" }],
  difficulty: "frontier",
  tags: ["commercial", "castle", "keyed-decoder"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "stdout",
  determinismRuns: 1,
  mustContain: ['"deviceorientation"', '"webdriver"'],
  mustNotContain: ['nv("'],
});
