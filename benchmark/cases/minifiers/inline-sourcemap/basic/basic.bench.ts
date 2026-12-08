import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "minifiers/inline-sourcemap/basic",
  suite: "catalog",
  category: "minifier",
  pipeline: [{ tool: "webpack", preset: "inline-vlq-sourcemap" }],
  difficulty: "medium",
  tags: ["sourcemap","vlq","rename"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "static-only",
  mustContain: ["firstValue"],
  bundler: { minModules: 2 },
});
