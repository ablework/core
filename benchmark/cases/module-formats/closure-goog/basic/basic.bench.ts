import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "module-formats/closure-goog/basic",
  suite: "catalog",
  category: "module-format",
  pipeline: [{ tool: "closure", preset: "goog-provide-require" }],
  difficulty: "low",
  tags: ["closure","goog.provide","goog.require"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "static-only",
  mustContain: ["goog.provide", "goog.require"],
});
