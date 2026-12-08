import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/proxy-get-trap/basic",
  suite: "families",
  category: "obfuscator",
  pipeline: [{ tool: "metaprog", preset: "proxy-get-trap" }],
  difficulty: "medium",
  tags: ["t11-metaprog","proxy","atob"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  mustContain: ['"Hello World"'],
  signals: { maxObfuscationSignalsOut: 0 },
});
