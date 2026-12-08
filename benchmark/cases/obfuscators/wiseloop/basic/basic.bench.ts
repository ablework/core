import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/wiseloop/basic",
  suite: "catalog",
  category: "obfuscator",
  pipeline: [{ tool: "wiseloop", preset: "wise-eval" }],
  difficulty: "medium",
  tags: ["wiseloop", "packer", "eval"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "stdout",
  mustContain: ["wiseloop_ok:"],
  mustNotContain: ["eval("],
});
