import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/number-encode/basic",
  suite: "catalog",
  category: "obfuscator",
  pipeline: [{ tool: "number-encode", preset: "charcode-map" }],
  difficulty: "low",
  tags: ["number-encode", "charcode"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "stdout",
  mustContain: ['"num_ok"'],
});
