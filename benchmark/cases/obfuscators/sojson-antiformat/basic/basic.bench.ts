import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/sojson-antiformat/basic",
  suite: "families",
  category: "obfuscator",
  pipeline: [{ tool: "sojson", preset: "antiformat-selfdefending" }],
  difficulty: "medium",
  tags: ["t7-commercial","sojson","antidebug","self-defending"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  mustContain: ["ok-commercial"],
  mustNotContain: ["(((.+)+)+)+$"],
  signals: { maxObfuscationSignalsOut: 0 },
});
