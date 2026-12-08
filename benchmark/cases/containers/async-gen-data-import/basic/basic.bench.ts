import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "containers/async-gen-data-import/basic",
  suite: "catalog",
  category: "container",
  pipeline: [{ tool: "container", preset: "async-ctor-and-data-import" }],
  difficulty: "medium",
  tags: ["async-constructor", "data-uri", "dynamic-import"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "static-only",
  mustContain: ["async_ctor", "Y29uc29sZS5sb2coImR5bl9pbXBvcnQiKTs="],
});
