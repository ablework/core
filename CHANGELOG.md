# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1](https://github.com/ablework/core/compare/v0.1.0...v0.1.1) (2026-12-08)


### Features

* **core:** initialize workspace and Wave 1 static security crates ([04a43fc](https://github.com/ablework/core/commit/04a43fc78a83db23ae17d3a80574308b416ca0c6))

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
