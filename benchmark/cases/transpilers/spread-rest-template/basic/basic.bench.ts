import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "transpilers/spread-rest-template/basic",
  suite: "catalog",
  category: "transpiler",
  pipeline: [{ tool: "babel", preset: "spread-rest-template" }],
  difficulty: "low",
  tags: ["spread","rest-params","template-literal","untranspile"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "stdout",
  mustContain: [/\{\s*\.\.\.base,\s*a:\s*1\s*\}/, "...rest", "`hello ${x}!`"],
});
