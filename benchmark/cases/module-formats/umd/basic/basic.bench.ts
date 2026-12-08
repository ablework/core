import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "module-formats/umd/basic",
  suite: "catalog",
  category: "module-format",
  pipeline: [{ tool: "umd", preset: "universal-wrapper" }],
  difficulty: "low",
  tags: ["umd","amd","cjs","global"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  mustContain: ["umd:"],
});
