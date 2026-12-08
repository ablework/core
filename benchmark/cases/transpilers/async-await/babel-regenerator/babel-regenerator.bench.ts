import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "transpilers/async-await/babel-regenerator",
  suite: "catalog",
  category: "transpiler",
  pipeline: [{ tool: "babel", preset: "async-to-generator-regenerator" }],
  difficulty: "high",
  tags: ["babel","regenerator","async-await","untranspile"],
  files: {
    ori: "./babel-regenerator.ori.js",
    proc: "./babel-regenerator.proc.js",
  },
  tier: "static",
  execMode: "static-only",
  mustContain: ["async function", "await api.get(id)"],
  mustNotContain: ["_asyncToGenerator", "regeneratorRuntime.wrap"],
  size: { expectSmallerThanProc: true },
});
