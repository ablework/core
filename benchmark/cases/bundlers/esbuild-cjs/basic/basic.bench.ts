import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "bundlers/esbuild-cjs/basic",
  suite: "catalog",
  category: "bundler",
  pipeline: [{ tool: "esbuild", preset: "minified-commonjs-esm" }],
  difficulty: "medium",
  tags: ["esbuild","bundler","commonjs"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  bundler: { minModules: 2 },
});
