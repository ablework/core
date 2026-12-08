import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "module-formats/webpack-to-esm/basic",
  suite: "catalog",
  category: "module-format",
  pipeline: [{ tool: "webpack", preset: "esm-helpers" }],
  difficulty: "medium",
  tags: ["webpack","esm","r.d","r.r"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "static-only",
  analyzerArgs: ["--esm"],
  mustContain: ["export { hello as greet }", "export default mainFn"],
});
