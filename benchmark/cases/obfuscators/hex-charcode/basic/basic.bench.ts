import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/hex-charcode/basic",
  suite: "catalog",
  category: "obfuscator",
  pipeline: [{ tool: "hex-charcode", preset: "fromCharCode" }],
  difficulty: "trivial",
  tags: ["hex", "fromCharCode"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "stdout",
  mustContain: ["decoded_hex_secret"],
  mustNotContain: ["fromCharCode"],
});
