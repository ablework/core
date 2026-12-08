import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/with-scope/basic",
  suite: "catalog",
  category: "obfuscator",
  pipeline: [{ tool: "with-scope", preset: "desugar" }],
  difficulty: "medium",
  tags: ["with", "scope", "desugar"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "stdout",
  mustContain: ["console.log(42)"],
  mustNotContain: ["with ("],
});
