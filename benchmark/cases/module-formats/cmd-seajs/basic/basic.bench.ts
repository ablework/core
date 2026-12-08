import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "module-formats/cmd-seajs/basic",
  suite: "catalog",
  category: "module-format",
  pipeline: [{ tool: "cmd", preset: "seajs-define" }],
  difficulty: "low",
  tags: ["cmd","seajs","define"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  mustContain: ["seaDefine"],
});
