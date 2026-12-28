import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import {
  mkdtemp,
  readdir,
  readFile,
  rm,
  stat,
  symlink,
  truncate,
  writeFile,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import {
  Analyzer,
  MAX_FILE_BYTES,
  MAX_LINE_BYTES,
  MAX_ROUTES,
  analyzeFile,
  parseLine,
  percentile,
} from '../analyzer.js';
import { REPORT_CSP, escapeHTML, htmlReport } from '../report.js';

const record = (extra = {}) =>
  JSON.stringify({ method: 'GET', path: '/api/checks', status: 200, duration_ms: 10, ...extra });

test('query strings and fragments are stripped before aggregation', () => {
  const analyzer = new Analyzer();
  analyzer.addLine(record({ path: '/api/checks?token=private' }));
  analyzer.addLine(record({ path: '/api/checks?status=open#section' }));
  const result = analyzer.summary();
  assert.equal(result.top_routes.length, 1);
  assert.equal(result.top_routes[0].requests, 2);
  assert.doesNotMatch(JSON.stringify(result), /private|token|status=open/);
});

test('counts errors by class and ignores invalid/blank records', () => {
  const analyzer = new Analyzer();
  analyzer.addLine(record());
  analyzer.addLine(record({ status: 404 }));
  analyzer.addLine(record({ status: 503 }));
  analyzer.addLine('{bad');
  analyzer.addLine('');
  const result = analyzer.summary();
  assert.equal(result.requests, 3);
  assert.equal(result.client_errors, 1);
  assert.equal(result.server_errors, 1);
  assert.equal(result.error_rate_percent, 66.67);
  assert.equal(result.invalid_lines, 1);
  assert.equal(result.blank_lines, 1);
});

test('combined logs parse without inventing duration data', () => {
  const parsed = parseLine(
    '192.0.2.1 - - [19/Oct/2026:06:00:00 +0000] "GET /health HTTP/1.1" 200 12 "-" "Example/1.0"',
  );
  assert.equal(parsed.path, '/health');
  assert.equal(parsed.duration_ms, undefined);
  const http2 = parseLine(
    '192.0.2.1 - - [19/Oct/2026:06:00:00 +0000] "POST /submit HTTP/2" 201 - "-" "Example/2.0"',
  );
  assert.equal(http2.method, 'POST');
  assert.equal(http2.status, 201);
  const analyzer = new Analyzer();
  analyzer.addLine(JSON.stringify(parsed));
  assert.equal(analyzer.summary().latency.p95_ms, null);
});

test('nearest-rank percentiles, bounds, and zero-duration samples are correct', () => {
  assert.equal(percentile([1, 2, 3, 4, 5], 95), 5);
  assert.equal(percentile([4, 1, 3, 2], 50), 2);
  assert.equal(percentile([10, 20, 30], 0), 10);
  assert.equal(percentile([10, 20, 30], 100), 30);
  assert.equal(percentile([], 95), null);
  assert.throws(() => percentile([1, 2], Number.NaN), RangeError);
  assert.throws(() => percentile([1, 2], -1), RangeError);
  assert.throws(() => percentile([1, 2], 101), RangeError);
  assert.throws(() => percentile([1, Number.POSITIVE_INFINITY], 50), TypeError);
  assert.throws(() => percentile('not-array', 50), TypeError);

  const analyzer = new Analyzer();
  analyzer.addLine(record({ duration_ms: 0 }));
  assert.equal(analyzer.summary().latency.samples, 1);
  assert.equal(analyzer.summary().latency.mean_ms, 0);
});

test('invalid statuses, timings, paths, control chars, and non-objects are rejected', () => {
  const invalidPayloads = [
    record({ status: '200' }),
    record({ status: 99 }),
    record({ status: 600 }),
    record({ duration_ms: -1 }),
    record({ duration_ms: 'fast' }),
    record({ duration_ms: null }),
    record({ duration_ms: 86_400_001 }),
    record({ path: 'https://example.com/' }),
    record({ path: '/' + 'a'.repeat(2048) }),
    record({ path: '/ok\x1b[31mred' }),
    record({ path: '/ok\x9b31mred' }),
    record({ path: '/ok\u202eevil' }),
    record({ method: 'get' }),
    '[1, 2, 3]',
    'null',
  ];
  for (const payload of invalidPayloads) {
    assert.throws(() => parseLine(payload), `Expected failure for payload: ${payload.slice(0, 60)}`);
  }
});

test('JSON prototype-pollution keys and large route sets are handled safely', () => {
  const analyzer = new Analyzer();
  analyzer.addLine(
    '{"__proto__":{"polluted":true},"constructor":{"prototype":{"x":1}},"method":"GET","path":"/safe","status":200,"duration_ms":5}',
  );
  assert.equal(({}).polluted, undefined);
  assert.equal(analyzer.summary().requests, 1);

  for (let i = 0; i < MAX_ROUTES + 5; i++) {
    analyzer.addLine(record({ path: `/route/${i}`, status: i % 2 ? 500 : 200 }));
  }
  const summary = analyzer.summary();
  assert.equal(summary.requests, MAX_ROUTES + 6);
  assert.ok(analyzer.routes.has('(other routes)'));
});

test('parseLine guards against oversized lines and ReDoS-like inputs', () => {
  const oversized = JSON.stringify({ method: 'GET', path: '/' + 'a'.repeat(MAX_LINE_BYTES), status: 200 });
  assert.throws(() => parseLine(oversized), /maximum supported length/);

  const start = performance.now();
  const nearMatch =
    '192.0.2.1 - - [19/Oct/2026:06:00:00 +0000] "GET /path HTTP/1.1" 200 10 "-" "' + 'a'.repeat(100_000);
  assert.throws(() => parseLine(nearMatch), /Unsupported log format/);
  assert.ok(performance.now() - start < 250, 'Combined log parser should reject malformed long lines quickly');
});

test('HTML output escapes XSS payloads, enforces strict CSP, and sanitizes crafted summaries', () => {
  assert.equal(escapeHTML(`<>"'&\``), '&lt;&gt;&quot;&#39;&amp;&#96;');

  const analyzer = new Analyzer();
  analyzer.addLine(record({ path: '/x/<script>alert(1)</script>' }));
  analyzer.addLine(record({ path: '/x/"onclick="alert(1)' }));
  analyzer.addLine(record({ path: '/x/</script><img/src=x/onerror=alert(1)>' }));
  const report = htmlReport(analyzer.summary());

  assert.ok(report.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  assert.ok(report.includes('&quot;onclick=&quot;alert(1)'));
  assert.ok(report.includes(`<meta http-equiv="Content-Security-Policy" content="${REPORT_CSP}">`));
  assert.ok(report.includes("script-src 'none'"));
  assert.doesNotMatch(report, /<script[\s>]/i);
  assert.doesNotMatch(report, /https?:\/\//);

  const styleMatch = report.match(/<style>([\s\S]*?)<\/style>/);
  assert.ok(styleMatch);
  const expectedHash = createHash('sha256').update(styleMatch[1]).digest('base64');
  assert.ok(report.includes(`style-src 'sha256-${expectedHash}'`));

  // Defensive rendering even if htmlReport is called directly with crafted untrusted object
  const crafted = htmlReport({
    requests: '5"><script>alert(1)</script>',
    client_errors: -10,
    server_errors: Number.NaN,
    error_rate_percent: '100"><img src=x>',
    invalid_lines: 0,
    blank_lines: 0,
    statuses: { '200"><svg/onload=alert(1)>': '9"><script>' },
    latency: { samples: 1, mean_ms: 'bad', p50_ms: null, p95_ms: -5 },
    top_routes: [{ route: 'GET /<svg onload=alert(1)>', requests: 'bad', errors: 1 }],
    error_routes: [],
  });
  assert.doesNotMatch(crafted, /<script[\s>]/i);
  assert.doesNotMatch(crafted, /<svg/i);
  assert.doesNotMatch(crafted, /<img/i);
  assert.throws(() => htmlReport(null), TypeError);
});

test('file analysis handles mixed lines, CRLF, UTF-8 chunk boundaries, and oversized lines safely', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'logs-'));
  try {
    const filePath = join(directory, 'input.jsonl');
    const utf8Path = '/api/' + 'é'.repeat(250);
    const chunkSplitLine = JSON.stringify({ method: 'GET', path: utf8Path, status: 200, duration_ms: 5 });
    const hugeInvalidLine = 'x'.repeat(MAX_LINE_BYTES + 2048);
    const fillerValid = record({ path: '/filler', duration_ms: 10 });
    const content =
      Array.from({ length: 1200 }, () => fillerValid).join('\r\n') +
      '\r\n' +
      chunkSplitLine +
      '\r\n' +
      hugeInvalidLine +
      '\n' +
      record({ path: '/after-huge', status: 502, duration_ms: 20 }) +
      '\n' +
      'invalid\n';
    await writeFile(filePath, content, 'utf8');

    const result = await analyzeFile(filePath);
    assert.equal(result.requests, 1202);
    assert.equal(result.invalid_lines, 2);
    assert.equal(result.server_errors, 1);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('analyzeFile rejects symlinks, directories, devices, and files over 100 MiB', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'logs-sec-'));
  try {
    const realLog = join(directory, 'real.jsonl');
    const linkLog = join(directory, 'link.jsonl');
    const hugeLog = join(directory, 'huge.jsonl');
    await writeFile(realLog, record() + '\n');
    await symlink(realLog, linkLog);
    await writeFile(hugeLog, '');
    await truncate(hugeLog, MAX_FILE_BYTES + 1);

    await assert.rejects(() => analyzeFile(linkLog), /symlinks are not permitted/);
    await assert.rejects(() => analyzeFile(directory), /regular file/);
    await assert.rejects(() => analyzeFile('/dev/null'), /regular file/);
    await assert.rejects(() => analyzeFile(hugeLog), /100 MiB/);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('CLI writes private reports, refuses overwrite/symlinks/invalid paths, and fails on HTTP errors', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'log-cli-'));
  const cli = resolve('cli.js');
  try {
    const input = join(directory, 'input.jsonl');
    const html = join(directory, 'report.html');
    const json = join(directory, 'report.json');
    await writeFile(input, record({ status: 500 }) + '\n');

    const result = spawnSync(
      process.execPath,
      [cli, input, '--html', html, '--json', json, '--fail-on-errors'],
      { encoding: 'utf8' },
    );
    assert.equal(result.status, 1, result.stderr);
    assert.equal(JSON.parse(await readFile(json, 'utf8')).server_errors, 1);
    assert.equal((await stat(json)).mode & 0o777, 0o600);
    assert.equal((await stat(html)).mode & 0o777, 0o600);
    const entries = await readdir(directory);
    assert.equal(
      entries.some((entry) => entry.startsWith('.log-report-')),
      false,
      'No temporary report staging directory should remain',
    );

    const again = spawnSync(process.execPath, [cli, input, '--html', html], { encoding: 'utf8' });
    assert.equal(again.status, 2);
    assert.match(again.stderr, /already exists/);

    // If --html collides, --json must not be left behind as a partial output.
    const partialJson = join(directory, 'partial.json');
    const partialRun = spawnSync(
      process.execPath,
      [cli, input, '--json', partialJson, '--html', html],
      { encoding: 'utf8' },
    );
    assert.equal(partialRun.status, 2);
    assert.equal((await readdir(directory)).includes('partial.json'), false);

    // Dangling symlink destination must be refused
    const danglingLink = join(directory, 'dangling.html');
    await symlink(join(directory, 'nonexistent-target.html'), danglingLink);
    const symlinkRun = spawnSync(process.execPath, [cli, input, '--html', danglingLink], { encoding: 'utf8' });
    assert.equal(symlinkRun.status, 2);
    assert.match(symlinkRun.stderr, /already exists/);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('CLI supports --help and --version and rejects malformed output flags and empty logs', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'log-flags-'));
  const cli = resolve('cli.js');
  try {
    const helpRun = spawnSync(process.execPath, [cli, '--help'], { encoding: 'utf8' });
    assert.equal(helpRun.status, 0);
    assert.match(helpRun.stdout, /Usage:/);

    const versionRun = spawnSync(process.execPath, [cli, '--version'], { encoding: 'utf8' });
    assert.equal(versionRun.status, 0);
    assert.match(versionRun.stdout, /^web-log-inspector v\d+\.\d+\.\d+/);

    const input = join(directory, 'valid.jsonl');
    await writeFile(input, record() + '\n');

    for (const args of [
      [input, '--json', ''],
      [input, '--html', directory + '/'],
      [input, '--json', join(directory, 'same.out'), '--html', join(directory, 'same.out')],
      [input, '--json', join(directory, 'missing-dir', 'out.json')],
      ['--unknown'],
    ]) {
      const bad = spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' });
      assert.equal(bad.status, 2, `Expected exit code 2 for args: ${args.join(' ')}`);
    }

    const empty = join(directory, 'empty.log');
    await writeFile(empty, 'not a supported log\n');
    const emptyRun = spawnSync(process.execPath, [cli, empty], { encoding: 'utf8' });
    assert.equal(emptyRun.status, 2);
    assert.match(emptyRun.stderr, /No valid/);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test('CLI handles broken stdout pipes (EPIPE) without crashing', async () => {
  const cli = resolve('cli.js');
  const child = spawn(process.execPath, [cli, resolve('samples/access.jsonl')], {
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stderr = '';
  child.stderr.on('data', (chunk) => {
    stderr += chunk.toString('utf8');
  });
  child.stdout.once('data', () => {
    child.stdout.destroy();
  });
  const code = await new Promise((resolveExit) => {
    child.on('close', resolveExit);
  });
  assert.equal(code, 0, stderr);
  assert.equal(stderr, '');
});

test('line byte limit excludes a single CRLF terminator at chunk boundaries', async () => {
  const base = record();
  const exact = base + ' '.repeat(MAX_LINE_BYTES - Buffer.byteLength(base));
  assert.equal(parseLine(exact + '\r').status, 200);
  assert.throws(() => parseLine(exact + ' ' + '\r'), /maximum supported length/);
  const directory = await mkdtemp(join(tmpdir(), 'logs-limit-'));
  try {
    const filePath = join(directory, 'input.jsonl');
    for (const prefix of ['', '\n'.repeat(65535), '\n'.repeat(65534)]) {
      await writeFile(filePath, prefix + exact + '\r\n' + exact + ' \r\n' + exact + '\n' + record() + '\n');
      const result = await analyzeFile(filePath);
      assert.equal(result.requests, 3);
      assert.equal(result.invalid_lines, 1);
      assert.equal(result.blank_lines, prefix.length);
    }
    await writeFile(filePath, exact + '\r');
    assert.equal((await analyzeFile(filePath)).requests, 1);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});
