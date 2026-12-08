import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "bundlers/bun-bundle/basic",
  suite: "catalog",
  category: "bundler",
  pipeline: [{ tool: "bun", preset: "commonjs-esm" }],
  difficulty: "low",
  tags: ["bun","bundler","scope-hoisting"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  bundler: { minModules: 2 },
});
