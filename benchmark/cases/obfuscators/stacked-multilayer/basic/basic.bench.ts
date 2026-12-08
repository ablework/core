import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/stacked-multilayer/basic",
  suite: "catalog",
  category: "stacked",
  pipeline: [
    { tool: "hex", preset: "escape" },
    { tool: "packer", preset: "base36" },
    { tool: "atob", preset: "eval" },
  ],
  difficulty: "high",
  tags: ["stacked", "atob", "packer", "hex"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "stdout",
  mustContain: ["multi_layer_ok"],
  mustNotContain: ["eval(", "atob("],
});
