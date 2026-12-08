import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "bundlers/rspack/basic",
  suite: "catalog",
  category: "bundler",
  pipeline: [{ tool: "rspack", preset: "chunk-push" }],
  difficulty: "medium",
  tags: ["rspack","chunk-push","bundler"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "static-only",
  bundler: { minModules: 2, minResolvedEdgeRatio: 1.0 },
});
