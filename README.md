# Web Log Inspector

[![checks](https://github.com/cuzzaintit321/web-log-inspector/actions/workflows/checks.yml/badge.svg)](https://github.com/cuzzaintit321/web-log-inspector/actions/workflows/checks.yml)

![web-log-inspector project banner](docs/project-banner.webp)

A **JavaScript / Node.js** command-line tool that turns HTTP request logs into an error summary, route rankings, response-time statistics, and a self-contained HTML report. No npm dependencies, external services, or network requests.

## Engineering overview

An offline analysis pipeline that validates and streams HTTP access records, aggregates route-level errors and latency percentiles without external packages, and writes JSON or self-contained HTML reports atomically. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for data flow and security boundaries.

**Source map**

- [`cli.js`](cli.js) — CLI argument validation, pre-flight checks, atomic report publication, and signal/pipe handling.
- [`analyzer.js`](analyzer.js) — Bounded streaming file reader, JSONL/combined parser, and `Analyzer` aggregation engine.
- [`report.js`](report.js) — HTML escaping, strict CSP header generation, and offline HTML report renderer.
- [`samples/`](samples) — Fictional JSONL, combined log, and demo HTML report fixtures.
- [`test/analyzer.test.js`](test/analyzer.test.js) — Automated unit, security, and CLI integration tests (`node --test`).

## Run the sample

Requires Node.js 20 or newer. No `npm install` is needed.

```bash
node cli.js --help
node cli.js --version
node cli.js samples/access.jsonl
mkdir -p reports
node cli.js samples/access.jsonl --html reports/demo.html --json reports/demo.json
```

Open `reports/demo.html` in your browser. The report contains embedded CSS, no JavaScript, a strict Content Security Policy (`default-src 'none'`, `script-src 'none'`, SHA-256 style hash), and no remote assets. It can also be printed using the browser's print command.

The fictional JSONL sample contains **10 requests, one 4xx, two 5xx, a 30% combined error rate, p50 22 ms, and p95 940 ms**. The 95th percentile of only ten samples is the largest sample under the documented nearest-rank method; it should not be mistaken for a stable production latency estimate.

## Supported input

JSON Lines: one object per line, with the following fields:

```json
{"method":"GET","path":"/api/health","status":200,"duration_ms":14.5}
```

`method`, `path`, and numeric `status` are required. `duration_ms` is optional and must be a finite nonnegative number no greater than one day in milliseconds (`86400000`). Only origin-form paths beginning with `/` (up to `2048` characters, free of ASCII/C1 control characters and Unicode bidi controls) are accepted. Paths may contain query strings or fragments, which are removed before aggregation. Methods must be 1–16 uppercase ASCII letters. Statuses must be integers between 100 and 599.

Nginx/Apache **combined access logs** are also accepted:

```bash
node cli.js samples/access.combined
```

This parser supports the conventional quoted request, status, byte count, referrer, and user-agent structure. Custom formats, escaped-quote fields, malformed requests, and other variants can be rejected. Combined logs do not provide response times in this parser, so latency is shown as unavailable rather than fabricated. Mixed supported formats are accepted in the same file. Timestamps are not interpreted; the tool does not calculate time-window request rates or uptime.

## Analysis

| Output | Meaning |
| --- | --- |
| Valid requests | Successfully parsed records |
| 4xx / 5xx counts | Client/server HTTP status classes |
| Combined error rate | `(4xx + 5xx) / valid records × 100` |
| Status/method distribution | Counts of exact statuses and methods |
| Top routes | Method + path grouped after removing query/fragment |
| Error routes | Routes ranked by count of 4xx/5xx responses |
| Mean / p50 / p95 | Only records that supply `duration_ms` |
| Invalid/blank lines | Explicitly reported parsing exclusions |

Percentiles use exact nearest rank, not interpolation. All timing samples are retained for sorting. Route counts are capped at 10,000 distinct method/path keys; additional distinct routes are grouped into `(other routes)`. Reports show the top 15 routes in each ranking, while the terminal shows the top five. Numeric IDs in paths are not normalized into route templates.

Input logs must be regular files (symlinks, directories, FIFOs, and device files are rejected via `lstat` + `O_NOFOLLOW` + `fstat`) no larger than 100 MiB, streamed in 64 KiB chunks with a bounded 1 MiB per-line limit. Oversized lines are discarded while streaming and counted as invalid without buffering unbounded memory. Memory depends on timing samples and distinct routes; this is not a constant-memory analyzer for multi-gigabyte datasets.

## Output files and exit codes

Output files are created with private `0o600` permissions via `mkdtemp` staging, `fsync`, and atomic `link(2)` and never overwrite existing files or symlinks. Pre-flight checks validate `--json` and `--html` paths before analysis, and multi-file failures roll back partial output. Create parent folders first and choose new filenames for repeat reports.

```bash
node cli.js samples/access.jsonl --fail-on-errors
```

- **0:** valid records analyzed (or `--help` / `--version` printed, or clean `EPIPE` pipe termination). Malformed lines may still be present and are counted.
- **1:** analysis succeeded, but `--fail-on-errors` detected any 4xx/5xx responses. Requested reports are still written.
- **2:** invalid arguments, symlink/non-regular/oversized input, format failure, no valid records, or output path conflict.

## Privacy and security

The tool does not retain client IPs, user agents, request bodies, or query strings. However, **route paths can contain account IDs, emails, or other private data**. Reports are not automatically anonymized. Inspect outputs before sharing; never commit real access logs or reports containing customer data. The ignored `logs/` and `reports/` folders are intended for local files.

The report HTML escapes all dynamic values (`&`, `<`, `>`, `"`, `'`, `` ` ``), validates numeric fields, includes `referrer: no-referrer`, and enforces a strict Content Security Policy (`default-src 'none'; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';` with a SHA-256 hash for the embedded stylesheet). No findings are transmitted anywhere by the analyzer. See [SECURITY.md](SECURITY.md) for the full threat model and vulnerability reporting guidance.

## Tests and checks

```bash
npm run check
npm test
bash -n publish.sh
```

13 tests in [`test/analyzer.test.js`](test/analyzer.test.js) cover query stripping, error aggregation, combined logs without timing, percentile math and bounds, prototype-pollution key safety, ReDoS/oversized-line guards, input symlink/device/100 MiB enforcement, HTML escaping and SHA-256 CSP enforcement, bounded chunked streaming with CRLF/UTF-8, atomic `0o600` report generation, CLI argument validation (`--help`, `--version`, `--fail-on-errors`, overwrite/symlink refusal), and `EPIPE` broken-pipe handling. CI runs syntax checks, `shellcheck`, tests, and CLI artifact verification on Node.js 20 and 22.

No automated visual browser layout check was run in headless CI; HTML structure, escaping, and CSP directives are tested programmatically.

## Additional documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Security Policy](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)
- [Changelog](CHANGELOG.md)

## Publish

With the GitHub CLI signed in, [`publish.sh`](publish.sh) bootstraps a fresh repository if neither `.git` nor the remote GitHub repository exists:

```bash
bash publish.sh
```

## Commercial Licensing

Original proprietary material is reserved to Jason Paul Edwards. Commercial use, redistribution, resale and white-label licensing require prior written authorization and agreed licensing fees, except where existing licenses, applicable law or GitHub terms permit otherwise. Third-party materials retain their respective licenses.

For pricing and licensing inquiries, visit [jasonpauledwards.com](https://jasonpauledwards.com/). See [LICENSE](LICENSE) for applicable terms.
