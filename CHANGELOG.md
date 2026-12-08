# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `analyzer helper` for agent-facing AST facts and source search.
- Repository scaffolding, community health files, and agent instructions.
- `@zeitgeist/providers`, with dependency-free HackerOne and Bugcrowd API
  clients, shared retries, and origin-checked pagination.

### Removed

- `crates/obfuscate`, `apps/obfuscator`, and the `analyzer obfuscate`
  subcommand. `core` is analyzer-first; the deobfuscator engine is the
  code-transformation surface.
