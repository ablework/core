import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/urlencode/basic",
  suite: "catalog",
  category: "obfuscator",
  pipeline: [{ tool: "urlencode", preset: "decodeURIComponent" }],
  difficulty: "low",
  tags: ["urlencode", "eval", "bookmarklet"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "stdout",
  mustContain: ["url_decoded_ok"],
  mustNotContain: ["eval("],
});
