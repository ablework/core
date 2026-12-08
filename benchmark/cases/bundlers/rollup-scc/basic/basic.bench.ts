import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "bundlers/rollup-scc/basic",
  suite: "catalog",
  category: "bundler",
  pipeline: [{ tool: "rollup", preset: "scope-hoisted-scc" }],
  difficulty: "medium",
  tags: ["rollup","vite","scope-hoisting","bundler"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  bundler: { minModules: 2 },
});
