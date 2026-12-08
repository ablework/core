import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "module-formats/cjs-to-esm/basic",
  suite: "catalog",
  category: "module-format",
  pipeline: [{ tool: "babel", preset: "cjs-esmodule-interop" }],
  difficulty: "medium",
  tags: ["cjs","esm","interopRequireDefault","esmodule"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "static-only",
  analyzerArgs: ["--esm"],
  mustContain: ['import _api from "./api"', "export var loadProfile"],
  mustNotContain: ["_interopRequireDefault"],
});
