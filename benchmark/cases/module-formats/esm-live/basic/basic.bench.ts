import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "module-formats/esm-live/basic",
  suite: "catalog",
  category: "module-format",
  pipeline: [{"tool":"esm","preset":"native-esm"}],
  difficulty: "trivial",
  tags: ["esm","export","import"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "static-only",
  mustContain: ["export const answer", "export default function run"],
  mustNotContain: ["true ?"],
});
