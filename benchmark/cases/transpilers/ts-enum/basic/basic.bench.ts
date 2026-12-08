import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "transpilers/ts-enum/basic",
  suite: "catalog",
  category: "transpiler",
  pipeline: [{ tool: "tsc", preset: "enum-iife" }],
  difficulty: "low",
  tags: ["typescript","enum","untranspile"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  mustContain: ["Object.freeze(", "Red: 0", "0: \"Red\"", "Custom: \"custom\""],
});
