import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "transpilers/async-await/ts-try-catch-finally",
  suite: "catalog",
  category: "transpiler",
  pipeline: [{ tool: "tsc", preset: "es5-async-try-finally" }],
  difficulty: "high",
  tags: ["typescript","async-await","try-catch-finally","untranspile"],
  files: {
    ori: "./ts-try-catch-finally.ori.js",
    proc: "./ts-try-catch-finally.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  mustContain: ["async function runTask(x)", "try {", "catch (e_1)", "finally {", "await fetchItem(x)"],
  mustNotContain: ["__awaiter", "__generator"],
  size: { expectSmallerThanProc: true, maxRatioVsProc: 0.25 },
});
