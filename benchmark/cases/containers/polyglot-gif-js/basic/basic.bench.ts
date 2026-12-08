import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "containers/polyglot-gif-js/basic",
  suite: "catalog",
  category: "container",
  pipeline: [{ tool: "polyglot", preset: "gif89a-js" }],
  difficulty: "medium",
  tags: ["polyglot", "gif", "carving"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.gif" },
  tier: "static",
  execMode: "static-only",
  mustContain: ["console.log(3)"],
});
