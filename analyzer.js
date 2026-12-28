import { constants as fsConstants } from 'node:fs';
import { lstat, open } from 'node:fs/promises';

export const MAX_FILE_BYTES = 100 * 1024 * 1024;
export const MAX_LINE_BYTES = 1024 * 1024;
export const MAX_ROUTES = 10_000;
export const MAX_DURATION_MS = 86_400_000;

const READ_CHUNK_BYTES = 64 * 1024;
const COMBINED_LOG_RE = /^\S+ \S+ \S+ \[[^\x00-\x1f\x7f\]]+\] "([A-Z]{1,16}) ([^\s"]{1,2048}) HTTP\/\d+(?:\.\d+)?" (\d{3}) (?:\d+|-) "[^"\r\n]*" "[^"\r\n]*"(?:\s.*)?$/;
// Reject ASCII control chars, whitespace, C1 controls (8-bit CSI), and Unicode bidi controls.
const UNSAFE_PATH_CHARS_RE = /[\x00-\x20\x7f-\x9f\u200e\u200f\u202a-\u202e\u2066-\u2069]/;

function compareStrings(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

export function parseLine(line) {
  if (typeof line !== 'string') throw TypeError('Log line must be a string');
  const normalized = line.endsWith('\r') ? line.slice(0, -1) : line;
  if (normalized.length > MAX_LINE_BYTES || Buffer.byteLength(normalized, 'utf8') > MAX_LINE_BYTES) {
    throw Error('Line exceeds maximum supported length');
  }

  let item;
  if (normalized.trimStart().startsWith('{')) {
    item = JSON.parse(normalized);
  } else {
    // Nginx/Apache combined-log request and status; trailing fields are ignored.
    const match = normalized.match(COMBINED_LOG_RE);
    if (!match) throw Error('Unsupported log format');
    item = { method: match[1], path: match[2], status: Number(match[3]) };
  }

  if (typeof item !== 'object' || item === null || Array.isArray(item)) {
    throw Error('Invalid log record');
  }
  const status = Object.hasOwn(item, 'status') ? item.status : undefined;
  const method = Object.hasOwn(item, 'method') ? item.method : undefined;
  const rawPath = Object.hasOwn(item, 'path') ? item.path : undefined;
  const durationMs = Object.hasOwn(item, 'duration_ms') ? item.duration_ms : undefined;

  if (!Number.isInteger(status) || status < 100 || status > 599) throw Error('Invalid status');
  if (typeof method !== 'string' || !/^[A-Z]{1,16}$/.test(method)) throw Error('Invalid method');
  if (
    typeof rawPath !== 'string' ||
    !rawPath.startsWith('/') ||
    rawPath.length > 2048 ||
    UNSAFE_PATH_CHARS_RE.test(rawPath)
  ) {
    throw Error('Invalid request path');
  }
  if (
    durationMs !== undefined &&
    (typeof durationMs !== 'number' || !Number.isFinite(durationMs) || durationMs < 0 || durationMs > MAX_DURATION_MS)
  ) {
    throw Error('Invalid duration');
  }

  // Drop query strings/fragments; never retain IPs, user agents or request bodies.
  return {
    method,
    path: rawPath.split(/[?#]/, 1)[0],
    status,
    duration_ms: durationMs,
  };
}

export function percentile(values, percent) {
  if (!Array.isArray(values)) throw TypeError('Percentile values must be an array');
  if (typeof percent !== 'number' || !Number.isFinite(percent) || percent < 0 || percent > 100) {
    throw RangeError('Percentile must be a finite number between 0 and 100');
  }
  if (!values.length) return null;
  const sorted = values
    .map((value) => {
      if (typeof value !== 'number' || !Number.isFinite(value)) {
        throw TypeError('Percentile values must be finite numbers');
      }
      return value;
    })
    .sort((a, b) => a - b);
  const index = Math.min(sorted.length - 1, Math.max(0, Math.ceil((percent / 100) * sorted.length) - 1));
  return sorted[index];
}

export class Analyzer {
  constructor() {
    this.total = 0;
    this.invalid = 0;
    this.blank = 0;
    this.statuses = new Map();
    this.methods = new Map();
    this.routes = new Map();
    this.durations = [];
    this.durationSum = 0;
    this.errors4xx = 0;
    this.errors5xx = 0;
  }

  addLine(line) {
    if (typeof line !== 'string') {
      this.invalid++;
      return;
    }
    if (!line.trim()) {
      this.blank++;
      return;
    }
    let item;
    try {
      item = parseLine(line);
    } catch {
      this.invalid++;
      return;
    }
    this.total++;
    const statusKey = String(item.status);
    this.statuses.set(statusKey, (this.statuses.get(statusKey) ?? 0) + 1);
    this.methods.set(item.method, (this.methods.get(item.method) ?? 0) + 1);
    if (item.status >= 400 && item.status < 500) this.errors4xx++;
    if (item.status >= 500) this.errors5xx++;

    let key = `${item.method} ${item.path}`;
    if (!this.routes.has(key) && this.routes.size >= MAX_ROUTES) key = '(other routes)';
    const route = this.routes.get(key) || { route: key, requests: 0, errors: 0 };
    route.requests++;
    if (item.status >= 400) route.errors++;
    this.routes.set(key, route);

    if (item.duration_ms !== undefined) {
      this.durations.push(item.duration_ms);
      this.durationSum += item.duration_ms;
    }
  }

  summary() {
    const routes = [...this.routes.values()].sort(
      (a, b) => b.requests - a.requests || compareStrings(a.route, b.route),
    );
    const sampleCount = this.durations.length;
    return {
      schema_version: 1,
      requests: this.total,
      invalid_lines: this.invalid,
      blank_lines: this.blank,
      client_errors: this.errors4xx,
      server_errors: this.errors5xx,
      error_rate_percent: this.total
        ? Number((((this.errors4xx + this.errors5xx) / this.total) * 100).toFixed(2))
        : 0,
      statuses: Object.fromEntries([...this.statuses.entries()].sort(([a], [b]) => Number(a) - Number(b))),
      methods: Object.fromEntries([...this.methods.entries()].sort(([a], [b]) => compareStrings(a, b))),
      latency: {
        samples: sampleCount,
        mean_ms: sampleCount ? Number((this.durationSum / sampleCount).toFixed(2)) : null,
        p50_ms: percentile(this.durations, 50),
        p95_ms: percentile(this.durations, 95),
      },
      top_routes: routes.slice(0, 15),
      error_routes: routes
        .filter((route) => route.errors > 0)
        .sort((a, b) => b.errors - a.errors || compareStrings(a.route, b.route))
        .slice(0, 15),
      route_limit: MAX_ROUTES,
      latency_method: 'exact nearest-rank percentile; only records with duration_ms',
    };
  }
}

export async function analyzeFile(filePath) {
  if (typeof filePath !== 'string' || !filePath) {
    throw TypeError('Input path must be a non-empty string');
  }

  const linkMeta = await lstat(filePath);
  if (linkMeta.isSymbolicLink()) {
    throw Error('Input must be a regular file (symlinks are not permitted)');
  }
  if (!linkMeta.isFile() || linkMeta.size > MAX_FILE_BYTES) {
    throw Error('Input must be a regular file no larger than 100 MiB');
  }

  const openFlags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0);
  let handle;
  try {
    handle = await open(filePath, openFlags);
  } catch (error) {
    if (error?.code === 'ELOOP') {
      throw Error('Input must be a regular file (symlinks are not permitted)');
    }
    throw error;
  }

  const analyzer = new Analyzer();
  try {
    const fdMeta = await handle.stat();
    if (!fdMeta.isFile() || fdMeta.size > MAX_FILE_BYTES) {
      throw Error('Input must be a regular file no larger than 100 MiB');
    }

    const chunkBuffer = Buffer.allocUnsafe(READ_CHUNK_BYTES);
    let pendingChunks = [];
    let pendingBytes = 0;
    let skippingOversizedLine = false;
    let totalBytes = 0;

    while (true) {
      const { bytesRead } = await handle.read(chunkBuffer, 0, chunkBuffer.length, null);
      if (bytesRead === 0) break;

      totalBytes += bytesRead;
      if (totalBytes > MAX_FILE_BYTES) {
        throw Error('Input grew beyond 100 MiB while reading');
      }

      const chunk = chunkBuffer.subarray(0, bytesRead);
      let offset = 0;

      while (offset < chunk.length) {
        const newlineIndex = chunk.indexOf(0x0a, offset);
        if (newlineIndex === -1) {
          const tail = chunk.subarray(offset);
          if (!skippingOversizedLine) {
            // Keep at most one extra byte for a possible CRLF terminator.
            if (pendingBytes + tail.length > MAX_LINE_BYTES + 1) {
              skippingOversizedLine = true;
              pendingChunks = [];
              pendingBytes = 0;
            } else if (tail.length > 0) {
              pendingChunks.push(Buffer.from(tail));
              pendingBytes += tail.length;
            }
          }
          break;
        }

        const segment = chunk.subarray(offset, newlineIndex);
        if (skippingOversizedLine) {
          analyzer.invalid++;
          skippingOversizedLine = false;
          pendingChunks = [];
          pendingBytes = 0;
        } else {
          // Allow a single trailing CR on CRLF lines at the byte limit.
          const finalChunk = segment.length > 0 ? segment : pendingChunks.at(-1);
          const trailingCR = finalChunk?.at(-1) === 0x0d;
          const effectiveBytes = pendingBytes + segment.length - (trailingCR ? 1 : 0);
          if (effectiveBytes > MAX_LINE_BYTES) {
            analyzer.invalid++;
          } else if (pendingChunks.length === 0) {
            analyzer.addLine(segment.toString('utf8'));
          } else {
            const line = Buffer.concat([...pendingChunks, segment]).toString('utf8');
            analyzer.addLine(line);
          }
          pendingChunks = [];
          pendingBytes = 0;
        }
        offset = newlineIndex + 1;
      }
    }

    if (skippingOversizedLine) {
      analyzer.invalid++;
    } else if (pendingBytes > 0) {
      const lastBuf = Buffer.concat(pendingChunks);
      const effectiveBytes =
        lastBuf.length > 0 && lastBuf[lastBuf.length - 1] === 0x0d ? lastBuf.length - 1 : lastBuf.length;
      if (effectiveBytes > MAX_LINE_BYTES) {
        analyzer.invalid++;
      } else {
        analyzer.addLine(lastBuf.toString('utf8'));
      }
    }
  } finally {
    await handle.close();
  }

  return analyzer.summary();
}
