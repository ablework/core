import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/antidebug-timing/basic",
  suite: "catalog",
  category: "obfuscator",
  pipeline: [{ tool: "obfuscator.io", preset: "self-defending" }],
  difficulty: "medium",
  tags: ["antidebug", "self-defending", "redos-trap"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "stdout",
  mustContain: ["console.log", '"alive"'],
  mustNotContain: ["debugger", "while"],
});
