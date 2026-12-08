import { format } from "node:util";

export function writeOut(...args: readonly unknown[]): void {
  process.stdout.write(`${format(...args)}\n`);
}
