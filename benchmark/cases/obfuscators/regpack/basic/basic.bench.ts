import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/regpack/basic",
  suite: "catalog",
  category: "obfuscator",
  pipeline: [{ tool: "regpack", preset: "with-split-join" }],
  difficulty: "high",
  tags: ["regpack", "packer", "with"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "stdout",
  mustContain: ["regpack_a regpack_b"],
  mustNotContain: ["eval("],
});
