import { defineBench } from "../../../../src/schema";

// Target once closure-array trampoline unrolling lands: mustNotContain: ["arr3[a_0]()"]
export default defineBench({
  id: "commercial/castle/closure-array-trampoline",
  suite: "commercial",
  category: "obfuscator",
  pipeline: [{ tool: "castle", preset: "closure-array-trampoline" }],
  difficulty: "frontier",
  tags: ["commercial", "castle", "trampoline", "cff"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "stdout",
  determinismRuns: 1,
  mustContain: ["r_2 = [x + 1]", "r_3 = [y * 2]"],
  mustNotContain: ["arr3[a_0]()"],
});
