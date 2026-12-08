import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "bundlers/webpack-chunk-push/basic",
  suite: "catalog",
  category: "bundler",
  pipeline: [{ tool: "webpack", version: "5", preset: "chunk-push" }],
  difficulty: "medium",
  tags: ["webpack","chunk-push","bundler"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "static-only",
  bundler: { minModules: 2, minResolvedEdgeRatio: 1.0 },
});
