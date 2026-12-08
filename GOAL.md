
 === FILE: GOAL.md (repo root) ===
# GOAL.md — authoritative. If any other instruction conflicts, this file wins.

## Mission
Extend crates/deobfuscate into a general-purpose static JS deobfuscator: no
file-specific or site-specific logic anywhere in the Rust crate. Every
technique must be describable without naming "Twitter," "cv0," or any
individual file. Twitter and cv0 are TEST SUBJECTS, not special cases.

## Definition of done (in order — do not skip ahead)
1. Run the deobfuscator (unmodified technique set, no per-file hacks) over
   every file in twitter/. "Every file" means the full current directory
   listing, not a fixed count — re-glob it, don't hardcode 25 or any number.
2. Run it over ~/cv0/cv0.js.
3. From the deobfuscated+humanized output of both, determine how to generate:
   - the Castle token
   - the x-client-transaction-id
   Both algorithms must be reconstructed from what the static deobfuscator
   extracted — not fetched, not observed from a live network capture, not
   hand-copied from the obfuscated source by a human reading it.
4. Ship a tested TypeScript library at twitter-new/gold.ts that generates
   both values, in humanized (readable, documented) form.

## Hard constraints
- Rust crate only. No second deobfuscator, interpreter, or ad-hoc script in
  any other language, anywhere in the repo, ever. If the obfuscation needs a
  virtual machine, bytecode interpreter, or WASM evaluator to crack statically,
  build that INSIDE crates/deobfuscate (new module, general-purpose, reusable
  on any input) — research external crates/libraries for this if needed, but
  the capability must live in the crate.
- Static only. No browser, no headless Chrome, no live network call, no
  executing the target site's JS in any runtime, ever — including to "check"
  an answer.
- No manual edit that changes code semantics to pull out a value, unless that
  edit is generalized into a deobfuscator pass anyone could re-run. (Renaming
  for readability is fine — that's humanizing, not a logic change.)
- No duplicate logic: before adding a pass or helper, grep for an existing one
  that does the same thing and extend/reuse it instead of copy-pasting.
- Preserve and improve performance: every existing test and the full-corpus
  run must not get slower release-to-release without a NOTES.md entry
  explaining why. Prefer O(n) passes over repeated re-parses. Profile before
  optimizing — record the before/after numbers, don't guess.

## Output requirements
- Output files must be SMALLER than input and MORE readable: real variable
  names (evidence-based, via the existing naming module), no dead scaffold,
  no dispatcher/flattening noise, logically grouped code a human can follow
  top to bottom without re-running anything.
- gold.ts must be a clean library: typed exports, no leftover obfuscated
  identifiers, doc comments explaining what each token generation step does
  and why, plus a test suite that proves each generated token is structurally
  valid (and, where checkable offline, matches a captured known-good sample).

## Timeouts (per-file budget for the deobfuscation step)
budget_seconds = max(60, 60 * ceil(file_size_kb / 100))
e.g. ≤100KB → 60s, 101–200KB → 120s, 201–300KB → 180s. If a file needs more,
that is a signal the current approach is wrong for that input shape — fix the
general technique, don't special-case the file or silently extend its budget.

## Documentation
Keep a running JOURNAL.md (separate from NOTES.md's working scratchpad):
every technique added, every dead end and why it failed, every design
decision, in the order you made them. At the end nothing should be "left
behind" — no orphaned experiment, no unexplained TODO, no silent workaround.

## Open questions for the human before starting (ask, don't assume)
1. Is a captured known-good Castle token / transaction-id sample available to
   validate against, or must validity be purely structural/algorithmic?
2. Confirm "dehumanize" in the original brief meant "deobfuscate" for cv0, not
   a separate requirement.
