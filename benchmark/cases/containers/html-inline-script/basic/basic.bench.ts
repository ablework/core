import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "containers/html-inline-script/basic",
  suite: "catalog",
  category: "container",
  pipeline: [{ tool: "html-container", preset: "inline-script" }],
  difficulty: "low",
  tags: ["html", "container", "script-carving"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.html" },
  tier: "static",
  execMode: "static-only",
  mustContain: ["html_42"],
});
