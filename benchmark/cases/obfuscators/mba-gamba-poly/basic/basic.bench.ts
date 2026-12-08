import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/mba-gamba-poly/basic",
  suite: "catalog",
  category: "obfuscator",
  pipeline: [{ tool: "scrambler-mba", preset: "gamba-affine-inverse" }],
  difficulty: "frontier",
  tags: ["mba", "gamba", "polynomial", "affine-inverse"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "probes",
  probes: [
    { fn: "gamba_fn", args: [5, 7, 9], expected: 43 },
    { fn: "gamba_fn", args: [0, 99, -4], expected: -2 },
  ],
  mustContain: ["Math.imul(x, y) + z", "x + 2"],
  mustNotContain: ["-1431655765"],
});
