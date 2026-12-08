import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "obfuscators/binary-uint8-strings/basic",
  suite: "families",
  category: "obfuscator",
  pipeline: [{ tool: "binary-strings", preset: "uint8array-xor" }],
  difficulty: "medium",
  tags: ["t3-non-hex","uint8array","textdecoder"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  mustContain: ['"binary"'],
  mustNotContain: ["decodeBytes(["],
  signals: { maxObfuscationSignalsOut: 0 },
});
