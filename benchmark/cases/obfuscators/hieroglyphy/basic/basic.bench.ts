import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/hieroglyphy/basic",
  suite: "catalog",
  category: "obfuscator",
  pipeline: [{ tool: "hieroglyphy", preset: "char-coercion" }],
  difficulty: "medium",
  tags: ["hieroglyphy", "esolang", "coercion"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "stdout",
  mustContain: ['"obj:42"'],
});
