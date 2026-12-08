import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "minifiers/indirect-this-call/basic",
  suite: "catalog",
  category: "minifier",
  pipeline: [{ tool: "terser", preset: "indirect-sequence-call" }],
  difficulty: "low",
  tags: ["terser","deminify","this-binding"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  mustContain: ['"ok"'],
});
