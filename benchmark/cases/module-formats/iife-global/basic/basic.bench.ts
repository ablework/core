import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "module-formats/iife-global/basic",
  suite: "catalog",
  category: "module-format",
  pipeline: [{ tool: "rollup", preset: "format-iife" }],
  difficulty: "trivial",
  tags: ["iife","global","script"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  mustContain: ["12"],
});
