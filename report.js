import { createHash } from 'node:crypto';

const HTML_ESCAPES = {
  '&': '&amp;',
  '<': '&lt;',
  '>': '&gt;',
  '"': '&quot;',
  "'": '&#39;',
  '`': '&#96;',
};

const REPORT_CSS = `
  :root{font-family:system-ui,sans-serif;color:#e9eef8;background:#0b1020;color-scheme:dark}*{box-sizing:border-box}body{margin:0}main{max-width:1120px;padding:42px 24px;margin:auto}h1{font-size:clamp(28px,5vw,40px);margin:12px 0}.eyebrow{color:#7ae0c4;font-size:12px;letter-spacing:2px;font-weight:700}.muted,p,footer{color:#a0b1ca}p,footer{font-size:13px;line-height:1.8}.metrics{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin:28px 0}.card,section{border:1px solid #2b3b57;border-radius:12px;background:#131e31;padding:22px}.card small{color:#a0b1ca}.card strong{display:block;font-size:30px;margin-top:10px}.two{display:grid;grid-template-columns:1fr 1fr;gap:16px}section{margin-bottom:16px;min-width:0}h2{font-size:17px;margin:0 0 18px}table{width:100%;border-collapse:collapse}th,td{text-align:left;border-bottom:1px solid #2b3b57;padding:12px 5px;font-size:12px}th{color:#a0b1ca;font-weight:500}td:first-child{overflow-wrap:anywhere}td:not(:first-child),th:not(:first-child){text-align:right}.status-row{display:flex;align-items:center;gap:14px;margin:14px 0}.status-row progress{flex:1;min-width:20px;accent-color:#7ae0c4}.status-row span{min-width:45px;text-align:right}.latency{display:flex;justify-content:space-between;border-bottom:1px solid #2b3b57;padding:12px 0;font-size:13px}.warning{color:#ffd09b}.table-wrap{overflow:auto}footer{margin-top:20px}@media(max-width:650px){.metrics{grid-template-columns:1fr 1fr}.two{grid-template-columns:1fr}.card{padding:16px}.card strong{font-size:25px}}@media print{:root{color:#111;background:#fff}.card,section{background:#fff;color:#111;break-inside:avoid}p,footer,.muted{color:#444}}
  `;

const STYLE_HASH = createHash('sha256').update(REPORT_CSS).digest('base64');
export const REPORT_CSP = `default-src 'none'; style-src 'sha256-${STYLE_HASH}'; img-src 'none'; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';`;

export function escapeHTML(value) {
  return String(value).replace(/[&<>"'`]/g, (character) => HTML_ESCAPES[character]);
}

function safeInt(value) {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) return 0;
  return Math.trunc(value);
}

function safeNumberText(value) {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) return '0';
  return escapeHTML(value);
}

function safeLatencyText(value) {
  if (value === null || value === undefined) return 'Not available';
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) return 'Not available';
  return `${escapeHTML(value)} ms`;
}

export function htmlReport(summary) {
  if (typeof summary !== 'object' || summary === null || Array.isArray(summary)) {
    throw TypeError('Summary must be a plain object');
  }
  const esc = escapeHTML;
  const requests = safeInt(summary.requests);
  const clientErrors = safeInt(summary.client_errors);
  const serverErrors = safeInt(summary.server_errors);
  const invalidLines = safeInt(summary.invalid_lines);
  const blankLines = safeInt(summary.blank_lines);
  const latency = typeof summary.latency === 'object' && summary.latency !== null ? summary.latency : {};
  const topRoutes = Array.isArray(summary.top_routes) ? summary.top_routes : [];
  const errorRoutes = Array.isArray(summary.error_routes) ? summary.error_routes : [];
  const statusMap =
    typeof summary.statuses === 'object' && summary.statuses !== null && !Array.isArray(summary.statuses)
      ? summary.statuses
      : {};

  const rows = (items) =>
    items
      .filter((item) => typeof item === 'object' && item !== null)
      .map(
        (item) =>
          `<tr><td>${esc(item.route ?? '')}</td><td>${esc(safeInt(item.requests))}</td><td>${esc(safeInt(item.errors))}</td></tr>`,
      )
      .join('') || '<tr><td colspan="3">No matching records.</td></tr>';

  const maxRequests = Math.max(requests, 1);
  const statuses = Object.entries(statusMap)
    .sort(([a], [b]) => Number(a) - Number(b))
    .map(([status, rawCount]) => {
      const count = safeInt(rawCount);
      return `<div class="status-row"><code>${esc(status)}</code><progress max="${esc(maxRequests)}" value="${esc(Math.min(count, maxRequests))}" aria-label="HTTP status ${esc(status)}: ${esc(count)} of ${esc(requests)} requests"></progress><span>${esc(count)}</span></div>`;
    })
    .join('');

  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="${REPORT_CSP}"><meta name="referrer" content="no-referrer"><title>Web Log Inspector Report</title><style>${REPORT_CSS}</style></head><body><main><div class="eyebrow">OPERATIONS / LOG ANALYSIS</div><h1>Web Log Inspector</h1><p>Offline HTTP request summary · No scripts, remote assets, or automatic refresh</p>
  <div class="metrics"><div class="card"><small>Valid requests</small><strong>${esc(requests)}</strong></div><div class="card"><small>Client errors · 4xx</small><strong>${esc(clientErrors)}</strong></div><div class="card"><small>Server errors · 5xx</small><strong>${esc(serverErrors)}</strong></div><div class="card"><small>Combined error rate</small><strong>${safeNumberText(summary.error_rate_percent)}%</strong></div></div>
  <div class="two"><section><h2>HTTP status distribution</h2>${statuses || '<p>No valid records.</p>'}</section><section><h2>Response time</h2><div class="latency"><span>Measured requests</span><strong>${esc(safeInt(latency.samples))}</strong></div><div class="latency"><span>Mean</span><strong>${safeLatencyText(latency.mean_ms)}</strong></div><div class="latency"><span>Median · p50</span><strong>${safeLatencyText(latency.p50_ms)}</strong></div><div class="latency"><span>p95</span><strong>${safeLatencyText(latency.p95_ms)}</strong></div><p>Exact nearest-rank percentiles. Combined logs without duration fields do not contribute latency samples.</p></section></div>
  <section><h2>Top routes by request count</h2><div class="table-wrap"><table><thead><tr><th scope="col">Method / path</th><th scope="col">Requests</th><th scope="col">4xx + 5xx</th></tr></thead><tbody>${rows(topRoutes)}</tbody></table></div></section>
  <section><h2>Routes with errors</h2><div class="table-wrap"><table><thead><tr><th scope="col">Method / path</th><th scope="col">Requests</th><th scope="col">4xx + 5xx</th></tr></thead><tbody>${rows(errorRoutes)}</tbody></table></div></section>
  <p class="${invalidLines ? 'warning' : 'muted'}">${esc(invalidLines)} invalid line(s) skipped · ${esc(blankLines)} blank line(s) ignored.</p>
  <footer>Query strings and fragments are removed; route paths may still contain personal identifiers. Inspect this report before sharing. Analysis of supplied logs does not establish service uptime or a root cause.</footer></main></body></html>
`;
}
