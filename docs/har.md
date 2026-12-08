# HAR Inspection

The analyzer reads HTTP Archive (HAR 1.2) captures, filters entries with a small
deterministic query language, and produces stable summaries. This is useful for
authorized web assessments, regression comparison, and agent workflows where a capture
is the evidence.

HAR files routinely contain cookies, bearer tokens, and personal data. Treat them as
secrets. Do not commit captures or paste them into issue trackers without redaction.

---

## Commands

```sh
analyzer har query <file> '<expression>' [--format pretty|json] [--limit N] [--full] [-o out]
analyzer har summary <file> [--format pretty|json] [-o out]
```

| Flag | Applies to | Meaning |
|---|---|---|
| `--format pretty` | both | Human-readable output (default) |
| `--format json` | both | Stable JSON document |
| `--limit N` | query | Emit at most `N` entries; `matched` still counts all |
| `--full` | query | Include full request, response, timings, and connection data |
| `-o, --output` | both | Write to a file instead of stdout |

Exit codes: `0` success, `2` unreadable file, invalid HAR, or invalid query.

### Examples

```sh
# Failed POSTs
analyzer har query capture.har 'status >= 400 and method = "POST"'

# Everything sent to an API host, with bodies
analyzer har query capture.har 'host = "api.example.com"' --full

# Redirects and 3xx responses
analyzer har query capture.har 'redirected = true or statusClass = "3xx"'

# Response bodies containing a marker
analyzer har query capture.har 'responseBody contains "secret-token"'

# Path prefix, case-insensitive match
analyzer har query capture.har 'path startsWith "/api/v1/"'

# Wildcard match
analyzer har query capture.har 'url like "*login*"'

# First 20 large responses
analyzer har query capture.har 'status = 200 and size > 100000' --limit 20

# Host/status/MIME overview
analyzer har summary capture.har
```

---

## Query language

```text
expression := or
or         := and ("or" and)*
and        := not ("and" not)*
not        := "not" not | primary
primary    := "(" expression ")" | comparison
comparison := field operator literal
operator   := "=" | "==" | "!=" | ">" | ">=" | "<" | "<="
            | "contains" | "startsWith" | "endsWith" | "like" | "~"
literal    := string | number | "true" | "false" | "null"
```

Rules:

- `and` binds tighter than `or`; use parentheses for clarity.
- `not` binds tighter than `and`.
- String equality (`=`, `==`, `!=`) is exact and case-sensitive.
- `contains`, `startsWith`, `endsWith`, `like` are case-insensitive.
- `like` uses `*` for any sequence and `?` for one character.
- Numbers compare numerically; strings compare lexicographically for `<`/`>`.
- A missing field makes the comparison false (except `!=`, which is true).
- Nesting is capped at 64 levels.
- Unknown fields are parse errors, not silent false.

### Fields

| Field | Type | Notes |
|---|---|---|
| `index` | number | Zero-based position in the capture |
| `startedDateTime` | string | As recorded |
| `time` | number | Total entry time in ms |
| `method` | string | Request method |
| `url` | string | Full request URL |
| `host` | string | Derived from the URL |
| `path` | string | URL path without query |
| `scheme` | string | `http` or `https` |
| `queryString` | string | Raw query string |
| `status` | number | Response status |
| `statusText` | string | Response status text |
| `statusClass` | string | `1xx`, `2xx`, `3xx`, `4xx`, `5xx`, `error`, `unknown` |
| `mimeType` | string | Response MIME type |
| `requestMimeType` | string | Request body MIME type |
| `requestBody` | string | Request body text |
| `responseBody` | string | Decoded response body text |
| `requestHeaders` | string | Newline-separated `Name: value` |
| `responseHeaders` | string | Newline-separated `Name: value` |
| `redirectUrl` | string | `Location` target when recorded |
| `redirected` | boolean | Redirect URL present or status is 3xx |
| `size` | number | Response body size in bytes |
| `requestSize` | number | Request body size in bytes |
| `serverIpAddress` | string | When recorded |
| `connection` | string | When recorded |
| `pageref` | string | When recorded |
| `comment` | string | When recorded |

Dotted aliases are accepted for the common request/response paths, for example
`request.method`, `request.url`, `response.status`, `response.mimeType`,
`request.headers`, `response.body`, and `request.postData.text`.

Base64-encoded response bodies are decoded before matching or display. A decode failure
leaves the body as recorded; it is not an error.

---

## JSON output

### Query

```json
{
  "total": 5,
  "matched": 2,
  "truncated": false,
  "query": "status >= 400 and method = \"POST\"",
  "path": "capture.har",
  "entries": [
    {
      "index": 1,
      "startedDateTime": "2026-11-16T12:00:01.000Z",
      "timeMs": 84.2,
      "method": "POST",
      "url": "https://api.example.com/login",
      "host": "api.example.com",
      "path": "/login",
      "query": "",
      "status": 401,
      "statusText": "Unauthorized",
      "mimeType": "application/json",
      "size": 52
    }
  ]
}
```

`total` is the number of entries in the capture. `matched` is the number that satisfy
the query before `--limit`. `truncated` is true when `entries` is shorter than
`matched`.

With `--full`, each entry also carries `request`, `response`, `timings`, and any
recorded `serverIpAddress`, `connection`, and `pageref`.

### Summary

```json
{
  "entries": 5,
  "errors": 2,
  "totalTimeMs": 312.4,
  "methods": { "GET": 3, "POST": 2 },
  "statusClasses": { "2xx": 2, "4xx": 2, "5xx": 1 },
  "mimeTypes": { "application/javascript": 1, "application/json": 2, "text/html": 2 },
  "hosts": [
    { "host": "api.example.com", "requests": 3, "errors": 2, "bytes": 1840 }
  ],
  "slowest": [
    { "index": 4, "method": "GET", "url": "https://example.com/", "status": 200, "timeMs": 120.1 }
  ]
}
```

`errors` counts failed (status `0`) and 4xx/5xx responses. Maps are sorted by key;
hosts and slowest entries are sorted deterministically.

---

## Limits and safety

- A HAR file is read into memory. The HTTP service caps HAR files at 64 MiB; the CLI
  has no artificial cap but should not be pointed at multi-gigabyte captures.
- No network requests are made while reading a HAR.
- Bodies are decoded only for display; nothing is executed.
- Query parsing is bounded and does not use `eval`.
- The CLI writes no timestamps or machine-specific paths beyond the input path you
  provide.
- In JSON output, `path` is echoed as given. Use a relative path if the report will be
  shared.
