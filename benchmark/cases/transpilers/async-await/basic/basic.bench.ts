import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "transpilers/async-await/basic",
  suite: "curated",
  category: "transpiler",
  pipeline: [{ tool: "tsc", preset: "es5-async" }],
  difficulty: "medium",
  tags: ["typescript", "async-await", "untranspile"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  mustContain: ["async function loadValue", "await Promise.resolve(21)"],
  mustNotContain: ["__awaiter", "__generator", "_a.label"],
  size: { expectSmallerThanProc: true, maxRatioVsProc: 0.2 },
  signals: { maxObfuscationSignalsOut: 0 },
});
