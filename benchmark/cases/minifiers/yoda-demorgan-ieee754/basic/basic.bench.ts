import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "minifiers/yoda-demorgan-ieee754/basic",
  suite: "catalog",
  category: "minifier",
  pipeline: [{ tool: "esbuild", preset: "yoda-demorgan-ieee754" }],
  difficulty: "medium",
  tags: ["esbuild","ieee754","negative-zero","nan","demorgan"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "probes",
  probes: [
    { fn: "check", args: [-0, 1, "ok"], expected: ["-0", false, true] },
    { fn: "check", args: [0, 1, "ok"], expected: ["+0", false, true] },
    { fn: "check", args: [NaN, 1, "no"], expected: ["+0", true, false] },
  ],
  mustContain: ["!(a < b)", 's === "ok"'],
  mustNotContain: ['"ok" === s', "!0"],
});
