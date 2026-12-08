import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "evasion/crypto-subtle-aes-cbc/basic",
  suite: "catalog",
  category: "evasion",
  pipeline: [{ tool: "webcrypto", preset: "aes-cbc-eval" }],
  difficulty: "frontier",
  tags: ["crypto.subtle", "aes-cbc", "eval"],
  files: { ori: "./basic.ori.js", proc: "./basic.proc.js" },
  tier: "static",
  execMode: "static-only",
  mustContain: ["console.log(1)"],
});
