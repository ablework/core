import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/gnirts/basic",
  suite: "catalog",
  category: "obfuscator",
  pipeline: [{ tool: "gnirts", preset: "reverse-split-join" }],
  difficulty: "medium",
  tags: ["gnirts", "string-split", "computed-member"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "stdout",
  mustContain: ["9"],
  mustNotContain: ['split("")'],
});
