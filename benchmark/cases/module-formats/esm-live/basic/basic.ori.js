import { dep } from "./dep.js";
export const answer = dep + 1;
export default function run() {
  return answer;
}
