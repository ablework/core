import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "module-formats/amd/basic",
  suite: "catalog",
  category: "module-format",
  pipeline: [{ tool: "amd", preset: "requirejs-define" }],
  difficulty: "low",
  tags: ["amd","define","requirejs"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  mustContain: ["define("],
});
