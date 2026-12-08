import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/mba-linear/basic",
  suite: "curated",
  category: "obfuscator",
  pipeline: [{ tool: "mba-d810", preset: "linear-int32" }],
  difficulty: "medium",
  tags: ["mba", "d810", "simba", "int32"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "probes",
  probes: [
    { fn: "mbaAdd", args: [10, 25] },
    { fn: "mbaAdd", args: [-7, 42] },
    { fn: "mbaAdd", args: [0x7fffffff, 1] },
    { fn: "mbaAdd", args: [-0, 0] },
  ],
  mustContain: ["x + y"],
  mustNotContain: ["x ^ y", "x & y", "t1", "t2"],
  size: { expectSmallerThanProc: true },
  signals: { maxObfuscationSignalsOut: 0 },
});
