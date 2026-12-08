import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "minifiers/comma-logical-ternary/basic",
  suite: "catalog",
  category: "minifier",
  pipeline: [{ tool: "terser", preset: "comma-logical-ternary" }],
  difficulty: "low",
  tags: ["terser","deminify","comma","for-while"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  mustContain: ["if (", "true", "false"],
  mustNotContain: ["!0", "!1"],
});
