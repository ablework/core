import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "module-formats/systemjs/basic",
  suite: "catalog",
  category: "module-format",
  pipeline: [{ tool: "systemjs", preset: "system-register" }],
  difficulty: "medium",
  tags: ["systemjs","system.register"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  mustContain: ["System.register"],
});
