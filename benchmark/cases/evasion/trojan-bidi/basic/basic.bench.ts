import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "evasion/trojan-bidi/basic",
  suite: "families",
  category: "evasion",
  pipeline: [{ tool: "trojan-source", preset: "bidi-rlo" }],
  difficulty: "low",
  tags: ["t12-trojan-bidi","trojan-source","bidi","unicode"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  signals: { maxObfuscationSignalsOut: 0, expectedProcSignals: ["anti_analysis.trojan_source_bidi"] },
});
