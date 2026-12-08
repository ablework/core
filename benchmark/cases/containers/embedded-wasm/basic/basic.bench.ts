import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "containers/embedded-wasm/basic",
  suite: "families",
  category: "container",
  pipeline: [{ tool: "wasm-loader", preset: "base64-inline" }],
  difficulty: "medium",
  tags: ["t10-wasm-binary","wasm","extract"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  maxIssues: 0,
  expectedOutputFiles: [{ path: "wasm" }],
  signals: { maxObfuscationSignalsOut: 0 },
});
