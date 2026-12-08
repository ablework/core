import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/register-vm/basic",
  suite: "families",
  category: "obfuscator",
  pipeline: [{ tool: "vm-protect", preset: "register-8op" }],
  difficulty: "high",
  tags: ["t9-bytecode-vm","vm","register-vm"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  mustNotContain: [/\bswitch\s*\(\s*code\[/],
  signals: { maxObfuscationSignalsOut: 0 },
});
