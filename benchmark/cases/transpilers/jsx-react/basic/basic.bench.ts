import { defineBench } from "../../../../src/schema";

export default defineBench({
  id: "transpilers/jsx-react/basic",
  suite: "catalog",
  category: "transpiler",
  pipeline: [{ tool: "babel", preset: "react-jsx-automatic-and-classic" }],
  difficulty: "medium",
  tags: ["react","jsx","untranspile"],
  files: {
    ori: "./basic.ori.js",
    proc: "./basic.proc.js",
  },
  tier: "static",
  execMode: "static-only",
  jsxSyntax: true,
  analyzerArgs: ["--profile","react"],
  mustContain: ['<Card title="Hello" active count={n}>', '<ul className="list"><li>one</li></ul>', 'document.createElement("div")'],
});
