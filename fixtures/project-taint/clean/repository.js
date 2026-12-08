import { runQuery } from "./service.js";

export function loadUser(id) {
  return runQuery(id);
}
