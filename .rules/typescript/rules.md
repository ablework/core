# TypeScript Rules

## Toolchain & Runtime

- **Runtime & package manager**: Prefer **Bun** (`bun`, `bun test`, `bunx`).
- **Formatter & linter**: Prefer **Oxlint + Oxfmt** (`oxlint --deny-warnings` with `oxlint-tsgolint` for type-aware rules, `oxfmt --check .` via `.oxlintrc.json` and `.oxfmtrc.json`), or **Biome v1.9.4** (`bunx @biomejs/biome@1.9.4 check .` via `biome.json`) when selected via `--ts-linter biome`.
- **Compiler strictness**: Enable `"strict": true`, `"noUncheckedIndexedAccess": true`, and `"exactOptionalPropertyTypes": true` in `tsconfig.json`.

## Language & Style Rules

1. **No `any`**: Never use explicit `any` (`ast-grep`: `ts/no-explicit-any`). Use `unknown` with type guards, schema parsing, or proper generics.
2. **No non-null assertions (`!`)**: Never use postfix `!` (`ast-grep`: `ts/no-non-null-assertion`). Handle `null`/`undefined` explicitly via narrowing, `??`, or typed errors.
3. **No raw `console.log` / `console.debug`**: Ban `console.log` and `console.debug` (`ast-grep`: `ts/no-console-log`) in committed code. Use a structured logger (or `Effect.log` in Effect-TS, or `process.stdout.write` / `process.stderr.write` in standalone CLIs).
4. **No `@ts-ignore` or `debugger`**: Replace `@ts-ignore` with `@ts-expect-error` explaining *why* (`ast-grep`: `ts/no-ts-ignore`, auto-fixable) and never commit `debugger;` statements (`ast-grep`: `ts/no-debugger`).
5. **Immutability by default**: Prefer `readonly` properties, `ReadonlyArray<T>`, and `as const` over mutable structures.
6. **Discriminated unions over booleans**: Model mutually exclusive states with tagged/discriminated unions rather than optional fields or boolean flags.
7. **Explicit error handling**: Never swallow errors silently.

## Examples

### Good

```ts
type LoadResult =
  | { readonly ok: true; readonly value: string }
  | { readonly ok: false; readonly reason: string };

function readKey(bag: ReadonlyMap<string, string>, key: string): LoadResult {
  const value = bag.get(key);
  if (value === undefined) {
    return { ok: false, reason: `Missing key: ${key}` };
  }
  return { ok: true, value };
}

function parseJson(raw: unknown): string {
  if (typeof raw !== "string") {
    throw new TypeError("Expected string payload");
  }
  return raw.trim();
}

process.stdout.write(`${parseJson("  ready  ")}\n`);
```

### Bad

```ts
// Fails ts/no-explicit-any, ts/no-non-null-assertion, and ts/no-console-log
function badRead(bag: Map<string, any>, key: string): string {
  console.log("reading", key);
  return bag.get(key)!;
}
```
