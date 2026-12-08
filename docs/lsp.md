# Language server

Run the same binary in language-server mode:

```sh
analyzer lsp
```

The server speaks LSP over stdin/stdout with `Content-Length` framing. It uses the
project root from `initialize` (`rootUri`, `rootPath`, or the first workspace folder)
and loads `analyzer.json` from that root.

## Capabilities

- Text synchronization: **full** (`textDocumentSync: 1`).
- Position encoding: UTF-16, matching the scanner's column model.
- Push diagnostics: published after open, change, save, close, and configuration
  changes.
- `workspace/didChangeConfiguration` reloads `analyzer.json` and reanalyzes open
  documents.
- `shutdown`/`exit` follow the LSP lifecycle.

## Diagnostic mapping

| Finding severity | LSP severity |
|---|---|
| critical, high | `Error` |
| medium | `Warning` |
| low | `Information` |

The diagnostic `code` is the rule ID, `source` is `analyzer`, and `message` includes the
remediation help when available. `data` carries the stable fingerprint and category.

Parse and read issues are published as `parse-error` warnings. Inline
`analyzer-disable*` directives and configured rule overrides apply exactly as they do
in the CLI.

## Editor setup

Any LSP client can launch the binary. For Neovim:

```lua
vim.lsp.start({
  name = "analyzer",
  cmd = { "/absolute/path/to/analyzer", "lsp" },
  root_dir = vim.fs.root(0, { "analyzer.json", ".git" }),
})
```

For VS Code, register the executable as a language client for JavaScript and
TypeScript document selectors with `transport: stdio`.

There is no install step: build the Rust binary and point the editor at it.
