import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/array-encode/basic",
  suite: "catalog",
  category: "obfuscator",
  pipeline: [{ tool: "array-encode", preset: "eval-join" }],
  difficulty: "low",
  tags: ["array-encode", "eval"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "stdout",
  mustContain: ["arr_eval_ok"],
  mustNotContain: ["eval("],
});
