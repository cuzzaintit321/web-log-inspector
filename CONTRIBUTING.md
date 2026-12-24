# Contributing to Web Log Inspector

Thank you for your interest in improving `web-log-inspector`. Please review the repository [LICENSE](LICENSE) before contributing; public availability of this repository does not grant an open-source license, and contributions are subject to the repository's proprietary terms unless a separate written agreement applies.

## Development Principles

- **Zero Runtime Dependencies**: Keep `package.json` free of external runtime or dev dependencies. Use built-in `node:*` modules only.
- **Node.js Compatibility**: Target ESM compatibility with Node.js `>=20` (tested on Node 20 and 22 in CI).
- **Offline & Privacy-First**: Never introduce outbound network calls, telemetry, or external assets in reports.
- **Security by Default**: Preserve input file protections (`lstat`/`O_NOFOLLOW`), bounded streaming limits, strict input validation, atomic `0o600` output publication, and strict CSP/HTML escaping.

## Local Workflow

1. Create a focused branch from `main`.
2. Make concise, single-purpose edits with matching test coverage in `test/analyzer.test.js`.
3. Run all verification checks locally before pushing:

```bash
npm run check
npm test
bash -n publish.sh
node cli.js samples/access.jsonl
```

If `shellcheck` is installed locally, run `shellcheck publish.sh` as well.
4. Ensure no local log files, test outputs, or temporary `.log-report-*` directories remain in the working tree.
5. Open a pull request against `main` with a clear summary of changes, security/reliability impacts, and test results.
