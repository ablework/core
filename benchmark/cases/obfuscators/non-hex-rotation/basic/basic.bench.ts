import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/non-hex-rotation/basic",
  suite: "families",
  category: "obfuscator",
  pipeline: [{ tool: "string-array", preset: "non-hex-rotation" }],
  difficulty: "medium",
  tags: ["t3-non-hex","string-array","rotation"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  mustContain: ['"gamma-epsilon"'],
  mustNotContain: ["tableFn"],
  signals: { maxObfuscationSignalsOut: 0 },
});
