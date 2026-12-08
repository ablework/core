import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "bundlers/turbopack/basic",
  suite: "catalog",
  category: "bundler",
  pipeline: [{ tool: "turbopack", preset: "chunk-push" }],
  difficulty: "medium",
  tags: ["turbopack","nextjs","bundler"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "static-only",
  bundler: { minModules: 2, minResolvedEdgeRatio: 1.0 },
});
