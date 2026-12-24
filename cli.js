#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { readFileSync, rmSync } from 'node:fs';
import { link, lstat, mkdtemp, open, rm, stat, unlink } from 'node:fs/promises';
import { basename, dirname, join, resolve } from 'node:path';
import { analyzeFile } from './analyzer.js';
import { htmlReport } from './report.js';

const activeTempDirs = new Set();

function installSignalCleanup() {
  const onSignal = (signal) => {
    for (const dir of activeTempDirs) {
      try {
        rmSync(dir, { recursive: true, force: true });
      } catch {
        // Best-effort cleanup on termination.
      }
    }
    activeTempDirs.clear();
    process.exit(signal === 'SIGINT' ? 130 : 143);
  };
  process.once('SIGINT', onSignal);
  process.once('SIGTERM', onSignal);
  return () => {
    process.removeListener('SIGINT', onSignal);
    process.removeListener('SIGTERM', onSignal);
  };
}

function handleBrokenPipe(stream) {
  stream.on('error', (error) => {
    if (error?.code === 'EPIPE') {
      process.exitCode ??= 0;
      return;
    }
    throw error;
  });
}

function readPackageVersion() {
  const raw = readFileSync(new URL('./package.json', import.meta.url), 'utf8');
  return JSON.parse(raw).version;
}

function validateOutputPath(outputPath, flagName) {
  if (typeof outputPath !== 'string' || !outputPath.trim()) {
    throw Error(`Option ${flagName} requires a non-empty file path.`);
  }
  if (outputPath.includes('\0')) {
    throw Error(`Option ${flagName} contains an invalid null byte.`);
  }
  if (outputPath.endsWith('/') || outputPath.endsWith('\\')) {
    throw Error(`Option ${flagName} must point to a file, not a directory.`);
  }
  const base = basename(outputPath);
  if (!base || base === '.' || base === '..') {
    throw Error(`Option ${flagName} must point to a valid filename.`);
  }
  return resolve(outputPath);
}

async function preflightOutputPath(destination) {
  const parentDir = dirname(destination);
  let parentMeta;
  try {
    parentMeta = await stat(parentDir);
  } catch (error) {
    if (error?.code === 'ENOENT') {
      throw Error(`Output directory does not exist: ${parentDir}`);
    }
    throw error;
  }
  if (!parentMeta.isDirectory()) {
    throw Error(`Output parent path is not a directory: ${parentDir}`);
  }

  try {
    await lstat(destination);
    const existsError = Error('An output file already exists; choose a new filename.');
    existsError.code = 'EEXIST';
    throw existsError;
  } catch (error) {
    if (error?.code === 'ENOENT') return;
    throw error;
  }
}

async function syncDirectory(dirPath) {
  const parent = await open(dirPath, 'r');
  try {
    await parent.sync();
  } catch (error) {
    if (error?.code !== 'EINVAL' && error?.code !== 'ENOTSUP') throw error;
  } finally {
    await parent.close();
  }
}

async function publishReports(reports) {
  if (!reports.length) return;
  const createdDirs = [];
  const staged = [];
  const published = [];

  try {
    for (const { destination, content } of reports) {
      const directory = await mkdtemp(join(dirname(destination), '.log-report-'));
      createdDirs.push(directory);
      activeTempDirs.add(directory);
      const temporary = join(directory, 'report');
      const file = await open(temporary, 'wx', 0o600);
      try {
        await file.writeFile(content, 'utf8');
        await file.sync();
      } finally {
        await file.close();
      }
      staged.push({ directory, temporary, destination });
    }

    for (const entry of staged) {
      await link(entry.temporary, entry.destination);
      published.push(entry.destination);
      await syncDirectory(dirname(entry.destination));
    }
  } catch (error) {
    for (const destination of published) {
      try {
        await unlink(destination);
      } catch {
        // Best-effort rollback of partial multi-file publish.
      }
    }
    throw error;
  } finally {
    for (const directory of createdDirs) {
      activeTempDirs.delete(directory);
      await rm(directory, { recursive: true, force: true });
    }
  }
}

function formatErrorMessage(error) {
  if (error?.code === 'EEXIST') return 'An output file already exists; choose a new filename.';
  if (error?.code === 'ENOENT') return `Input file not found: ${error.path ?? error.message}`;
  return error?.message ?? 'Unexpected error';
}

handleBrokenPipe(process.stdout);
handleBrokenPipe(process.stderr);
const removeSignalCleanup = installSignalCleanup();

try {
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: {
      help: { type: 'boolean', short: 'h' },
      version: { type: 'boolean', short: 'v' },
      json: { type: 'string' },
      html: { type: 'string' },
      'fail-on-errors': { type: 'boolean' },
    },
  });

  if (values.help) {
    console.log(
      'Usage: node cli.js FILE [--json NEW_FILE] [--html NEW_FILE] [--fail-on-errors] [--version] [--help]\n' +
        'Supports JSONL request records and Nginx/Apache combined access logs. No network requests.',
    );
  } else if (values.version) {
    console.log(`web-log-inspector v${readPackageVersion()}`);
  } else {
    if (positionals.length !== 1 || !positionals[0]) {
      throw Error('Provide exactly one log filename. Use --help for usage.');
    }

    const jsonDestination = values.json !== undefined ? validateOutputPath(values.json, '--json') : null;
    const htmlDestination = values.html !== undefined ? validateOutputPath(values.html, '--html') : null;
    if (jsonDestination && htmlDestination && jsonDestination === htmlDestination) {
      throw Error('Options --json and --html must specify different output files.');
    }

    if (jsonDestination) await preflightOutputPath(jsonDestination);
    if (htmlDestination) await preflightOutputPath(htmlDestination);

    const summary = await analyzeFile(positionals[0]);
    if (!summary.requests) {
      throw Error(`No valid request records found (${summary.invalid_lines} invalid lines).`);
    }

    const outputs = [];
    if (jsonDestination) outputs.push({ destination: jsonDestination, content: `${JSON.stringify(summary, null, 2)}\n` });
    if (htmlDestination) outputs.push({ destination: htmlDestination, content: htmlReport(summary) });
    await publishReports(outputs);

    console.log(
      `WEB LOG INSPECTOR\nRequests: ${summary.requests}\n4xx: ${summary.client_errors} | 5xx: ${summary.server_errors} | Error rate: ${summary.error_rate_percent}%\nInvalid lines: ${summary.invalid_lines} | Latency samples: ${summary.latency.samples}\np50: ${summary.latency.p50_ms ?? 'N/A'} ms | p95: ${summary.latency.p95_ms ?? 'N/A'} ms`,
    );
    for (const item of summary.top_routes.slice(0, 5)) {
      console.log(`${item.requests} request(s), ${item.errors} error(s): ${item.route}`);
    }
    if (jsonDestination) console.log('JSON report saved.');
    if (htmlDestination) console.log('HTML report saved.');
    if (values['fail-on-errors'] && summary.client_errors + summary.server_errors > 0) {
      process.exitCode = 1;
    }
  }
} catch (error) {
  console.error(`Web Log Inspector: ${formatErrorMessage(error)}`);
  process.exitCode = 2;
} finally {
  removeSignalCleanup();
}
