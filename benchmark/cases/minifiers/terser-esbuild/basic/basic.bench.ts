import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "minifiers/terser-esbuild/basic",
  suite: "families",
  category: "minifier",
  pipeline: [{ tool: "terser", preset: "esbuild-idioms" }],
  difficulty: "low",
  tags: ["t8-minifier","terser","esbuild","deminify"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  mustContain: ['typeof a !== "undefined"'],
  mustNotContain: ['typeof a < "u"', /!\(b\s*===\s*0\)/, /return\s+d\s*=\s*d\s*\+\s*1\s*,/],
  signals: { maxObfuscationSignalsOut: 0 },
});
