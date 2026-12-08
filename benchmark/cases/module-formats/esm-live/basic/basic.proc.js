import { dep } from "./dep.js";
export const answer = dep + (true ? 1 : 2);
export default function run() {
  return answer;
}
