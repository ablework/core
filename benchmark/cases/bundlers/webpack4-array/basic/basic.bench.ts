import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "bundlers/webpack4-array/basic",
  suite: "catalog",
  category: "bundler",
  pipeline: [{ tool: "webpack", version: "4", preset: "array-modules" }],
  difficulty: "low",
  tags: ["webpack4","bundler","array-table"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  mustContain: ["wp4:"],
  bundler: { minModules: 2, minResolvedEdgeRatio: 1.0 },
});
