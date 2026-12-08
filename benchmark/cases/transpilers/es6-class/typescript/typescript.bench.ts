import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "transpilers/es6-class/typescript",
  suite: "catalog",
  category: "transpiler",
  pipeline: [{ tool: "tsc", preset: "es5-classes" }],
  difficulty: "low",
  tags: ["typescript","class","__extends","untranspile"],
  files: {
    ori: "./typescript.ori.js",
    proc: "./typescript.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  mustContain: ["class Greeter extends BaseGreeter", "hi()"],
  mustNotContain: ["__extends"],
  size: { expectSmallerThanProc: true },
});
