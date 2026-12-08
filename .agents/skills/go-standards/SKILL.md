---
name: go-standards
description: >-
  Write strict idiomatic Go using log/slog, wrapped errors, context.Context propagation,
  golangci-lint, and go test -race.
---

# Go Standards

Use this skill when writing or reviewing Go packages.

## Checklist

1. Use `log/slog` for logging; never use `fmt.Println`/`fmt.Printf`/`fmt.Print` outside tests or `cmd/` presentation.
2. Check and wrap errors with `fmt.Errorf("...: %w", err)`; never `panic(...)` in library or service code.
3. Pass `ctx context.Context` as the first parameter; never commit `context.TODO()`.
4. Verify with `gofmt`, `golangci-lint`, `go vet ./...`, `go test -race ./...`, and `ast-grep scan --error`.

See `.rules/golang/rules.md` for examples.
