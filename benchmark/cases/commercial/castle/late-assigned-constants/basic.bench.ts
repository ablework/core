import { defineBench } from "../../../../src/schema";

// Target once write-once propagation lands: mustContain: [".addEventListener", '"OffscreenCanvas"'], mustNotContain: ["[bk]", "[yp]"]
export default defineBench({
  id: "commercial/castle/late-assigned-constants",
  suite: "commercial",
  category: "obfuscator",
  pipeline: [{ tool: "castle", preset: "late-assigned-constants" }],
  difficulty: "frontier",
  tags: ["commercial", "castle", "late-assigned-constants"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "stdout",
  determinismRuns: 1,
  mustContain: [".addEventListener", '"OffscreenCanvas"'],
  mustNotContain: ["[bk]", "[yp]"],
});
