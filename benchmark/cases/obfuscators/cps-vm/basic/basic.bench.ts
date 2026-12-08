import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/cps-vm/basic",
  suite: "catalog",
  category: "obfuscator",
  pipeline: [{ tool: "cps-vm", preset: "reese84-style" }],
  difficulty: "high",
  tags: ["cps", "continuations", "anti-bot"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "probes",
  probes: [
    { fn: "f", args: [0], expected: 5 },
    { fn: "f", args: [10], expected: 25 },
  ],
  mustNotContain: ["t1 =>", "add("],
});
