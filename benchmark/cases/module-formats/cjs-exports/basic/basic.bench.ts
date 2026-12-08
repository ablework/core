import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "module-formats/cjs-exports/basic",
  suite: "catalog",
  category: "module-format",
  pipeline: [{ tool: "cjs", preset: "exports-surface" }],
  difficulty: "trivial",
  tags: ["cjs","module.exports","require"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  mustContain: ["exports.helper"],
});
