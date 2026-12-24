# Security Policy

## Threat Model & Design Boundaries

`web-log-inspector` is designed to run **offline** on local HTTP access logs with zero npm dependencies and zero network requests.

Key security controls implemented in the codebase:

- **Input File Safety**: `analyzeFile()` validates paths using `lstat`, `O_RDONLY | O_NOFOLLOW | O_NONBLOCK`, and `fstat` on the open descriptor, rejecting symlinks, directories, FIFOs, device files, and inputs larger than 100 MiB.
- **Bounded Memory & ReDoS Resistance**: Log files are streamed in 64 KiB byte chunks; lines larger than 1 MiB are skipped without unbounded buffering, and the combined-log parser avoids nested-quantifier backtracking.
- **Record & Terminal Output Validation**: Paths must start with `/`, stay within 2,048 characters, and contain no ASCII/C1 control characters (such as `ESC` or 8-bit `CSI`) or Unicode bidirectional controls.
- **Prototype Pollution Immunity**: `parseLine()` uses `Object.hasOwn` lookups on parsed objects, and `Analyzer` stores counts in `Map` instances serialized via `Object.fromEntries`.
- **HTML XSS & CSP Protection**: `htmlReport()` escapes `&`, `<`, `>`, `"`, `'`, and `` ` ``, validates numeric fields defensively, sets `referrer: no-referrer`, and enforces `default-src 'none'; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'` with a SHA-256 hash for its static stylesheet.
- **Private Atomic Report Publication**: Reports are staged in temporary directories with `0o600` permissions, flushed with `fsync`, and published via atomic `link(2)`, refusing to overwrite existing files or follow destination symlinks.

**Important Privacy Notice**: While IP addresses, user agents, request bodies, and query strings are discarded, route paths themselves may still contain account IDs or personal data. Always inspect generated reports before sharing.

## Supported Versions

Security fixes target the current `main` branch (`1.x`) on Node.js `>=20`.

## Reporting a Vulnerability

Do **not** open public GitHub issues for suspected security vulnerabilities.

Please contact the copyright holder privately via the contact details listed at [jasonpauledwards.com](https://jasonpauledwards.com/) and include:

1. Affected file(s) and version/commit SHA.
2. Minimal reproduction log sample or CLI flags.
3. Observed impact and suggested remediation, if known.
