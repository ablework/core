import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "bundlers/webpack5/basic",
  suite: "curated",
  category: "bundler",
  pipeline: [{ tool: "webpack", version: "5", preset: "minified-table" }],
  difficulty: "low",
  tags: ["webpack", "bundler", "module-table"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  mustContain: ["hello "],
  bundler: {
    minModules: 2,
    minResolvedEdgeRatio: 1.0,
  },
  signals: { maxObfuscationSignalsOut: 0 },
});
