# Go Rules

## Toolchain & Verification

- **Formatting & Imports**: `gofmt` / `goimports` must produce zero diff.
- **Linter**: Run `golangci-lint` (use the repository's `.golangci.yml` v2 template).
- **Static analysis & tests**: Run `go vet ./...` and `go test -race ./...`.

## Language & Architecture Rules

1. **Structured Logging (`log/slog`)**:
   - Use standard-library `log/slog` for all application and service logging.
   - **Banned** in non-test library/service code (`ast-grep`: `go/no-fmt-println`): `fmt.Println`, `fmt.Printf`, and `fmt.Print` (CLI presentation under `cmd/` may write explicitly to `os.Stdout`/`io.Writer`).
2. **Explicit Error Handling**:
   - Always check returned `error` values; wrap errors with context using `fmt.Errorf("operation: %w", err)`.
   - **Banned** in non-test code (`ast-grep`: `go/no-panic` and `go/no-os-exit`): avoid `panic(...)` and `os.Exit(...)` outside `main()`/`cmd/` so deferred cleanups run properly.
3. **Context Propagation & Explicit Initialization**:
   - Accept `ctx context.Context` as the first parameter of I/O, RPC, and cancellable functions.
   - **Banned** (`ast-grep`: `go/no-context-todo` and `go/no-init-func`): `context.TODO()` and package `init()` functions. Wire dependencies explicitly in constructors or `main()`, and restrict `context.Background()` to `main()` and tests.
4. **Resource Safety**:
   - Always `defer` cleanup (`rows.Close()`, `resp.Body.Close()`, `cancel()`), and bound goroutine lifetimes with `context.Context` or `errgroup.Group`.

## Examples

### Good

```go
func loadUser(ctx context.Context, logger *slog.Logger, id string) error {
	if id == "" {
		return errors.New("user id must not be empty")
	}
	if err := fetchFromStore(ctx, id); err != nil {
		return fmt.Errorf("load user %s: %w", id, err)
	}
	logger.InfoContext(ctx, "user loaded", "user_id", id)
	return nil
}
```

### Bad

```go
// Fails go/no-fmt-println, go/no-context-todo, and go/no-panic
func loadUserBad(id string) {
	fmt.Println("loading user", id)
	if err := fetchFromStore(context.TODO(), id); err != nil {
		panic(err)
	}
}
```
