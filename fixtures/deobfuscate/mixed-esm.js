// ESM fixture: a relative import plus named exports. This file must be parsed
// as a module; the supporting helper is a sibling ESM file.
import { greeting } from "./mixed-esm-helper.js";

export const target = "esm";

export function describe(name) {
  return greeting + " " + name;
}

console.log(describe(target));
