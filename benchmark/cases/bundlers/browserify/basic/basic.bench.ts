import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "bundlers/browserify/basic",
  suite: "catalog",
  category: "bundler",
  pipeline: [{ tool: "browserify", preset: "default" }],
  difficulty: "low",
  tags: ["browserify","bundler","cjs"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  bundler: { minModules: 2, minResolvedEdgeRatio: 1.0 },
});
