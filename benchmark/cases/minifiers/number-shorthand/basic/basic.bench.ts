import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "minifiers/number-shorthand/basic",
  suite: "catalog",
  category: "minifier",
  pipeline: [{ tool: "esbuild", preset: "number-boolean-shorthand" }],
  difficulty: "trivial",
  tags: ["esbuild","minify","literals"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  mustContain: ["true", "false", "undefined"],
  mustNotContain: ["!0", "!1"],
});
