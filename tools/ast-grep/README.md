# Effect ast-grep rules

Project-owned [ast-grep](https://ast-grep.github.io) rules for Effect
TypeScript. They catch patterns that type-check but bypass Effect's guarantees:
untyped failures, nested runtimes, and eager execution in library code.

Run them from the repository root:

```bash
bun run lint:effect
# or directly
ast-grep scan --config tools/ast-grep/sgconfig.yml packages/looker/src packages/looker/examples
```

| Rule | Severity | Catches |
| --- | --- | --- |
| `prefer-ref-make-unsafe` | warning | `Effect.runSync(Ref.make(...))`; pure allocation should use `Ref.makeUnsafe`. |
| `no-throw-in-effect-gen` | error | `throw` inside `Effect.gen` / `Effect.fn`, which becomes a defect. |
| `no-effect-fail-with-string` | error | `Effect.fail("...")`, which erases the tagged error type. |
| `no-untagged-error-fail` | error | `Effect.fail(new Error(...))` instead of a `Schema.TaggedError`. |
| `no-run-effect-in-gen` | error | `Effect.run*` nested inside `Effect.gen` / `Effect.fn`. |
| `no-error-subclass` | warning | Plain `Error` subclasses instead of `Schema.TaggedError`. |
| `no-bare-try-catch` | warning | Bare `try/catch` that hides failures from the error channel. |
| `no-drift-fs` | warning | Direct `node:fs` imports instead of the `FileSystem` service. |
| `no-run-effect-outside-edge` | warning | Eager `Effect.run*` outside the program edge. |
| `no-console-in-library` | warning | `console.*` instead of `Effect.log*` in library code. |

Intentional boundaries carry `// ast-grep-ignore: <rule-id>` with a comment
explaining why. Current suppressions are limited to request-body JSON parsing,
Node filesystem interop in the server, the Node request callback, and the
example runner.

## Prior art and licensing

The rule set was informed by the community
[`danielo515/effect-ast-grep-rules`](https://github.com/danielo515/effect-ast-grep-rules)
project (tested against Effect v3). That repository has no license, so its files
are not vendored here; these rules are written for Effect v4 and for this
package's conventions. We ran that external rule set against this package as a
review pass and fixed the findings it surfaced.
