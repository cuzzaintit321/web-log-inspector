# Architecture

`web-log-inspector` is a dependency-free Node.js ESM application structured as a three-stage offline pipeline.

## Pipeline Overview

```mermaid
flowchart LR
    Input["Log File (JSONL / Combined)"] --> Reader["analyzeFile() (lstat + O_NOFOLLOW + 64 KiB chunk reader)"]
    Reader --> Parser["parseLine() (JSONL / Linear Combined Regex)"]
    Parser --> Aggregator["Analyzer (Map-backed counts, 10k route cap, nearest-rank latency)"]
    Aggregator --> Summary["Summary Object (schema_version: 1)"]
    Summary --> Console["Stdout Summary & Exit Code"]
    Summary --> JsonOut["publishReports() -> .json (0o600)"]
    Summary --> HtmlGen["htmlReport() -> Escaped HTML + SHA-256 CSP"]
    HtmlGen --> HtmlOut["publishReports() -> .html (0o600)"]
```

## Modules

### `cli.js` (Entrypoint & Safe Publication)

- Parses CLI flags via `node:util` (`parseArgs`) supporting `--help`/`-h`, `--version`/`-v`, `--json`, `--html`, and `--fail-on-errors`.
- Installs `EPIPE` handlers on `process.stdout`/`process.stderr` and `SIGINT`/`SIGTERM` cleanup hooks for active staging directories.
- Pre-flights output destinations before analysis (`lstat` target must return `ENOENT`; parent directory must exist; `--json` and `--html` must resolve to distinct paths).
- Stages report files inside private `mkdtemp` directories (`0o600`, `fsync`), publishes via atomic `link(2)`, syncs parent directories, and rolls back partial multi-file publishes on error.

### `analyzer.js` (Bounded Reader & Aggregation Engine)

- **File Hardening (`analyzeFile`)**: Rejects symlinks, directories, FIFOs, and device files using `lstat` followed by `open(..., O_RDONLY | O_NOFOLLOW | O_NONBLOCK)` and `handle.stat()` to eliminate TOCTOU races and blocking opens. Enforces `MAX_FILE_BYTES` (100 MiB) both before and during reading.
- **Bounded Line Framing**: Streams raw 64 KiB `Buffer` chunks and splits on `0x0A` (`\n`). Lines exceeding `MAX_LINE_BYTES` (1 MiB) enter skip mode immediately without accumulating further bytes in memory, freeing buffers and counting one invalid line once the delimiter or EOF is reached.
- **Record Validation (`parseLine`)**: Supports JSONL objects and Nginx/Apache combined access log lines via a linear-time regex (`COMBINED_LOG_RE`). Validates integer HTTP statuses (`100–599`), uppercase ASCII methods (`1–16` chars), origin-form paths (`/` prefix, `<= 2048` chars, excluding ASCII/C1 control chars and Unicode bidi controls), and optional finite non-negative `duration_ms` (`<= 86,400,000`). Strips query strings and fragments (`?` / `#`).
- **Aggregation (`Analyzer`)**: Uses `Map` instances for `statuses`, `methods`, and `routes` (preventing prototype-key collisions) with deterministic code-unit sorting and a `MAX_ROUTES` cap (`10,000`), rolling overflow routes into `(other routes)`.

### `report.js` (Offline HTML Renderer)

- Computes a SHA-256 digest of the static inline CSS (`REPORT_CSS`) using `node:crypto` and embeds `<meta http-equiv="Content-Security-Policy">` with `default-src 'none'`, `script-src 'none'`, and the exact style hash.
- Escapes all string values (`&`, `<`, `>`, `"`, `'`, `` ` ``) and defensively coerces numeric/latency fields even if `htmlReport()` is invoked directly with untrusted summary objects.
- Outputs semantic, accessible HTML5 (`<head>`, `<body>`, `<main>`, `<th scope="col">`, `aria-label` on `<progress>`, dark/print media rules) with zero external network references.

## Data Contract (`schema_version: 1`)

`Analyzer.summary()` produces:

- `schema_version`: `1`
- `requests`, `invalid_lines`, `blank_lines`, `client_errors`, `server_errors`, `error_rate_percent`
- `statuses`: status code counts
- `methods`: HTTP method counts
- `latency`: `{ samples, mean_ms, p50_ms, p95_ms }`
- `top_routes`, `error_routes`: up to 15 route objects `{ route, requests, errors }`
- `route_limit`: `10000`
- `latency_method`: nearest-rank percentile documentation string
