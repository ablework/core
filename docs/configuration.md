# Configuration

The implemented configuration format is JSON. The engine looks for `analyzer.json`,
then `.analyzerrc.json`, at the scan root. Use `--config <path>` to select a file
explicitly.

A JSON Schema is published at
[`packages/config/schema.json`](../packages/config/schema.json). The TypeScript package
`@js-analysis/config` exports the schema, types, `defineConfig`, `validateConfig`, and
`isRuleEnabled`.

## Keys

| Key | Type | Default | Meaning |
|---|---|---|---|
| `include` | string[] | all | Glob patterns matched against project-relative paths |
| `exclude` | string[] | none | Glob patterns to remove from discovery |
| `maxFileSize` | integer | `2097152` | Files larger than this are reported as issues and skipped |
| `failOn` | severity or `"none"` | `"high"` | Minimum severity that produces exit code 1 |
| `followSymlinks` | boolean | `false` | Follow symbolic links during discovery |
| `baseline` | string | none | Baseline path, relative to the config file |
| `rules` | object | all enabled | Per-rule level or detailed override |

Unknown top-level keys, rule IDs, severities, and malformed globs are hard errors.

## Rule settings

```json
{
  "rules": {
    "correct/no-debugger": "off",
    "sec/weak-crypto": "low",
    "sec/hardcoded-secret": { "severity": "critical" },
    "sec/public-env-secret": { "enabled": false }
  }
}
```

String levels:

- `off`, `none`, `disabled` disable a rule.
- `low`, `medium`, `high`, `critical` enable it at that severity.
- `warn`/`error` are aliases for medium/high.
- `on`, `default`, `inherit` keep the built-in severity.

Detailed settings accept `enabled` and `severity`. `enabled: true` leaves the built-in
severity unchanged.

## Baselines

A baseline is a deterministic JSON document:

```json
{
  "version": 1,
  "fingerprints": ["0123456789abcdef"]
}
```

Fingerprints are computed from the rule ID, project-relative path, and normalized
source snippet. Line numbers are excluded. Generate one with:

```sh
analyzer scan --write-baseline .analyzer/baseline.json
```

Apply it with `--baseline <path>`, the `baseline` config key, or both. `--no-baseline`
ignores the configured file. Baseline-hidden findings remain in the JSON summary under
`summary.baselined` so CI can report the debt that is being tolerated.

## Suppressions

Inline directives take precedence over baselines:

```js
// analyzer-disable-next-line sec/sql-injection -- parameterized upstream
db.query(sql);

const token = "..."; // analyzer-disable-line sec/hardcoded-secret

/* analyzer-disable sec/weak-crypto */
crypto.createHash("md5");
/* analyzer-enable sec/weak-crypto */
```

A directive with no rule IDs suppresses every rule on its target lines. The JSON
summary reports `summary.suppressed`.

## Ignore behavior

Discovery respects `.gitignore`, `.ignore`, global git excludes, and these generated
directories regardless of ignore files:

`.git`, `node_modules`, `.next`, `.nuxt`, `.output`, `.turbo`, `.vercel`, `.cache`,
`dist`, `build`, `coverage`, `out`, `target`, `vendor`.

Minified bundles and TypeScript declaration files are skipped.
