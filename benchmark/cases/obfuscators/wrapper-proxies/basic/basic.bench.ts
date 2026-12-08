import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/wrapper-proxies/basic",
  suite: "catalog",
  category: "obfuscator",
  pipeline: [{ tool: "obfuscator.io", preset: "wrapper-proxies" }],
  difficulty: "medium",
  tags: ["wrapper", "inline", "merge-objects"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "stdout",
  mustContain: ["32"],
});
