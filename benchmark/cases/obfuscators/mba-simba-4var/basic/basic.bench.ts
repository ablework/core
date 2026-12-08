import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/mba-simba-4var/basic",
  suite: "catalog",
  category: "obfuscator",
  pipeline: [{ tool: "scrambler-mba", preset: "simba-4var" }],
  difficulty: "high",
  tags: ["mba", "simba", "4var"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "probes",
  probes: [
    { fn: "mix4", args: [1, 2, 4, 8], expected: 15 },
    { fn: "mix4", args: [13, 29, 7, 11], expected: 54 },
  ],
  mustContain: ["w + x", "y ^ z"],
  mustNotContain: ["w & x", "y & z"],
});
