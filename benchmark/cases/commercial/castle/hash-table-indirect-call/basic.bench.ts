import { defineBench } from "../../../../src/schema";

// Target once write-once propagation + .call.call normalization land: mustContain: ["Math", '"round"', '"push"'], mustNotContain: ["[bw][bw]"]
export default defineBench({
  id: "commercial/castle/hash-table-indirect-call",
  suite: "commercial",
  category: "obfuscator",
  pipeline: [{ tool: "castle", preset: "hash-table-indirect-call" }],
  difficulty: "frontier",
  tags: ["commercial", "castle", "hash-dispatch", "indirect-call"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "stdout",
  determinismRuns: 1,
  mustContain: ["recv[n_14](arg)", "seed ^ 2"],
  mustNotContain: ["[bw][bw]"],
});
