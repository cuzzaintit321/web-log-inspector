# Changelog

All notable changes to this project are documented in this file.

## [Unreleased]

### Security
- Hardened `analyzeFile()` with `lstat`, `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, and `fstat` checks to refuse symlinks, directories, FIFOs, and non-regular files without TOCTOU races.
- Replaced unbounded `readline` string buffering with a 64 KiB chunked byte reader enforcing `MAX_LINE_BYTES` (1 MiB) while streaming.
- Replaced plain `{}` aggregation maps in `Analyzer` with `Map` + `Object.fromEntries` and `Object.hasOwn` property checks for prototype-pollution immunity.
- Restricted `parseLine()` paths against C1 control characters (`0x7f–0x9f`), Unicode bidi controls, non-object JSON values, and oversized raw lines.
- Added strict `<meta http-equiv="Content-Security-Policy">` (`default-src 'none'`, `script-src 'none'`, SHA-256 style hash) and `no-referrer` metadata to `htmlReport()`, plus defensive numeric sanitization and backtick escaping.

### Reliability & CLI
- Added `--version` / `-v` flag, empty/directory/collision validation for `--json` and `--html` flags, pre-flight destination checks, and rollback on partial multi-file publish failures.
- Added `EPIPE` broken-pipe handlers on `stdout`/`stderr` and `SIGINT`/`SIGTERM` cleanup for temporary `.log-report-*` staging directories.
- Validated `percentile()` arguments and inputs (`Array.isArray`, finite `0..100` bounds, finite numeric values) and switched route/method sorting to locale-independent deterministic ordering.
- Improved HTML report semantics (`<head>`, `<body>`, `<th scope="col">`, `<progress aria-label="...">`) and regenerated `samples/demo-report.html`.
- Expanded `test/analyzer.test.js` to 13 tests and enhanced `.github/workflows/checks.yml` with `node --check`, `shellcheck`, and CLI report verification.
- Added `docs/ARCHITECTURE.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, and updated `README.md` and `package.json`.

## [1.0.0] - 2026-12-14

### Added
- Initial dependency-free Node.js HTTP log analyzer (`analyzer.js`, `cli.js`, `report.js`), sample fixtures (`samples/`), unit/CLI tests (`test/analyzer.test.js`), GitHub Actions CI (`checks.yml`), and bootstrap publisher (`publish.sh`).
- Atomic private (`0o600`) report publication via `mkdtemp`, `fsync`, and `link(2)`.
- Proprietary copyright notice (`LICENSE`) and commercial licensing documentation.
