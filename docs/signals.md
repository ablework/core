# Signal Fingerprinting

`analyzer signal` annotates a JavaScript artifact with what likely produced it and
which techniques it uses: bundlers, frameworks, runtimes, libraries, build tooling,
obfuscators, anti-analysis tricks, and security-relevant behavior.

Signals are annotations, not vulnerability findings. They do not carry severity, do
not affect scan exit codes, and do not replace the rule scanner. Their purpose is to
give a reader, or a later analysis stage, high-yield context with evidence that can
be checked against the source.

Every signal is expected to point at the bytes that led to it. Rules attach at least
one evidence span when a signal comes from text or an AST node. The absence of a
signal is not proof that a technology or technique is absent.

---

## Command

```sh
analyzer signal <file> [--format pretty|json] [-o <file>]
```

| Flag | Meaning |
|---|---|
| `--format pretty` | Human-readable output (default) |
| `--format json` | Stable schema-1 JSON document |
| `-o, --output` | Write the rendered text to a file instead of stdout |

Exit codes: `0` on success, `2` when the input cannot be read or the output cannot be
written. A parse problem inside the input is not a CLI failure; recoverable parse
errors still allow text and partial-AST signals.

### Pretty output

The shape is stable. Confidence appears as `[high]`, `[med]`, or `[low]`; a line for a
high-yield signal ends with `(high-yield)`. The final line counts all signals and how
many are high-yield.

```text
signals for bundle.js (2048 bytes)
  [high] bundler.webpack      webpack — webpack runtime marker  (high-yield)
  [med]  framework.nextjs     Next.js — __NEXT_DATA__ payload
  2 signal(s), 1 high-yield
```

The example is illustrative. Which signals appear depends on the file and on the
rules present in the build. An empty result is printed as:

```text
signals for clean.js (120 bytes)
  0 signal(s), 0 high-yield
```

---

## Schema 1

```json
{
  "schema": 1,
  "input": "bundle.js",
  "bytes": 2048,
  "signals": [
    {
      "id": "bundler.webpack",
      "kind": "bundler",
      "name": "webpack",
      "confidence": "high",
      "high_yield": true,
      "detail": "webpack runtime marker",
      "evidence": [
        {
          "detail": "found \"__webpack_require__\"",
          "start": 10,
          "end": 30
        }
      ]
    }
  ]
}
```

| Field | Meaning |
|---|---|
| `schema` | Document shape version. This document describes `1`. |
| `input` | File name only, never a directory or absolute path |
| `bytes` | Input size in bytes |
| `signals` | Signals sorted high-yield first, then by kind and id |

Signal fields:

| Field | Meaning |
|---|---|
| `id` | Stable identifier such as `bundler.webpack` |
| `kind` | Machine-readable category |
| `name` | Human-readable tool or behavior name |
| `confidence` | `low`, `medium`, or `high` |
| `high_yield` | Whether the signal is specific and actionable |
| `detail` | One-line explanation of what was observed |
| `evidence` | Byte spans in the analyzed input |

`kind` is one of `bundler`, `framework`, `runtime`, `library`, `build`, `obfuscator`,
`anti_analysis`, `security`, or `minification`.

Each evidence item has a `detail` and inclusive-exclusive byte offsets `start`/`end`
into the input. Duplicate signals with the same id are merged: the highest confidence
wins, `high_yield` is kept if any occurrence set it, and evidence is deduplicated,
sorted by offset, and capped at four spans.

---

## Id families

| Prefix | Answers |
|---|---|
| `bundler.*` | webpack, esbuild, Rollup, Vite, Browserify, Parcel |
| `framework.*` | React, Next.js, Vue, Nuxt, Angular, Svelte, Remix, Astro |
| `runtime.*` | Node.js, Deno, Bun, browser |
| `library.*` | common runtime libraries |
| `build.*` | transpilers, minifiers, source maps |
| `obfuscator.*` | obfuscator.io, JS-Confuser, JScrambler, custom string arrays |
| `anti_analysis.*` | debugger traps, devtools checks, integrity checks, sandbox checks |
| `security.*` | dangerous sinks, secret-like literals, wallet and crypto behavior |

Ids are part of the interface. Once an id is used, its meaning should not change; add
a new id instead of redefining an existing one.

### `high_yield`

`high_yield` marks a specific, actionable detection rather than a generic hint. A
webpack runtime marker or a named string-array scheme is high-yield; a lone `fetch`
call or a generic `function` keyword is not. High-yield signals sort first and are
counted in the pretty summary, so they are cheap to route to a later stage or a human
reviewer.

High-yield is not a severity or a vulnerability judgment. It only says the annotation
is concrete enough to act on.

### `confidence`

Confidence records how strongly the evidence supports the signal:

- `low` — a weak or ambiguous marker, or a single clue that could have another cause.
- `medium` — a strong marker with limited context, or several independent weak clues.
- `high` — a direct, tool-specific marker or an AST-level behavior that is unlikely to
  occur by accident.

These are rule-author assessments, not statistical probabilities. The evidence spans
are the part a reader can verify.

---

## Deobfuscation integration

When a deobfuscation run attaches a `signals.json` file alongside its recovered tree
and `manifest.json`, that file uses the same schema-1 document described here. The
`input` field is the file name only, and evidence offsets are relative to the text the
signals were computed from.

The `signal` command itself reads only the file passed on the command line. It does
not discover, merge, or rewrite `signals.json` files from earlier runs.

---

## Determinism

- The input is parsed once; text markers and AST-based signals are collected in the
  same pass.
- Output is sorted: high-yield first, then kind, then id.
- Duplicate ids are merged deterministically.
- Reports contain no timestamps, hostnames, random values, or absolute paths.
- The same input bytes and the same rule set produce byte-identical output.

---

## Limits and honesty

- Signals are heuristics. A marker in a comment, a copied banner, or an unused
  dependency can produce a signal without the behavior being reachable.
- Rules should prefer precise needles and AST nodes over guesses. Confidence and
  evidence are meant to make the remaining uncertainty visible.
- A missing signal proves nothing. It can mean the artifact is clean, the marker is
  unfamiliar, or a rule is not present in this build.
- Signals are not findings and do not change scan severity, baselines, or exit codes.
- If parsing fails fatally, only text-marker rules can contribute; AST signals may be
  absent.
- Evidence lists are capped at four spans per signal for readable output.
- The file is read into memory. The CLI does not execute the input, evaluate it, or
  make network requests.
- Byte offsets refer to the analyzed input. Re-encoding or reformatting the file
  invalidates them.

---

## Adding a rule

Rule modules live in `crates/signal/src/rules/`:

- `tech.rs` — `bundler.*`, `framework.*`, `runtime.*`, `library.*`, `build.*`
- `obfuscation.rs` — `obfuscator.*`, `anti_analysis.*`, minifier and anti-analysis
  fingerprints
- `security.rs` — `security.*`

Use the shared `Collector`:

- `push` adds a signal you built from an AST node or custom logic.
- `marker` records the first occurrence of one text needle as evidence.
- `any_marker` does the same for the first match from a set of needles.
- `sparse_evidence` turns an AST span into an evidence item.

Guidelines:

1. Choose a stable id in an existing family and a short human name.
2. Set confidence from the strength of the evidence, not from how interesting the
   result is.
3. Set `high_yield` only when the detection names a specific tool or trick and points
   at concrete evidence.
4. Keep `detail` to one deterministic line. Do not include paths, timestamps, or
   machine-specific data.
5. Add a unit test in the rule module for the marker or AST shape, and a fixture-based
   CLI test when the expected report changes.
6. Run `cargo test -p signal` and `cargo test -p cli --test signal`.
