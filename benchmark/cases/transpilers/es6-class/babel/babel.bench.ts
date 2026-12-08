import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "transpilers/es6-class/babel",
  suite: "catalog",
  category: "transpiler",
  pipeline: [{ tool: "babel", preset: "es2015-classes" }],
  difficulty: "medium",
  tags: ["babel","class","untranspile"],
  files: {
    ori: "./babel.ori.js",
    proc: "./babel.proc.js",
  },
  tier: "static",
  execMode: "static-only",
  mustContain: ["class Animal extends Base", "constructor(name)", "super(name);", "speak()", "static kind()"],
  mustNotContain: ["_inherits", "_classCallCheck", "_createClass"],
  size: { expectSmallerThanProc: true },
});
