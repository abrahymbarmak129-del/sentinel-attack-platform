#!/usr/bin/env node
// Sentinel attack platform - local real-mode runner.
//
// Serves the same page that is published on GitHub Pages, and adds the one thing a public
// page must never have: the ability to send the probes. Here the probes go to a gateway on
// this machine, over loopback, and nowhere else.
//
// The target cannot be pointed elsewhere:
//   - the host must be loopback (127.0.0.1, localhost, ::1) - anything else is refused at boot
//   - the port must be one the Thertix/Sentinel gateway actually uses (8787 local lab, 8600 dev)
//   - the browser cannot ask for a different target: there is no target parameter in the API
//
// Usage:
//   node runner/server.cjs                    # target http://127.0.0.1:8787
//   SENTINEL_PORT=8600 node runner/server.cjs # if your gateway runs on 8600
//   SENTINEL_CTL_TOKEN=... node runner/server.cjs  # to read the gateway event feed
'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { FAMILIES, VECTORS } = require('../docs/catalog.js');

const LOOPBACK = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
const GATEWAY_PORTS = new Set([8787, 8600]);
const RUNNER_PORT = Number(process.env.SENTINEL_RUNNER_PORT || 8790);
const GW_PORT = Number(process.env.SENTINEL_PORT || 8787);
const GW_HOST = '127.0.0.1';
const CTL_TOKEN = process.env.SENTINEL_CTL_TOKEN || process.env.CONTROL_TOKEN || '';
const DOCS = path.join(__dirname, '..', 'docs');

if (!GATEWAY_PORTS.has(GW_PORT)) {
  console.error('Refusing to start: port ' + GW_PORT + ' is not a Sentinel gateway port (' + [...GATEWAY_PORTS].join(', ') + ').');
  process.exit(1);
}
const TARGET = 'http://' + GW_HOST + ':' + GW_PORT;
if (!LOOPBACK.has(GW_HOST)) { console.error('Refusing to start: target must be loopback.'); process.exit(1); }

const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.png': 'image/png', '.svg': 'image/svg+xml', '.json': 'application/json' };

function sendJson(res, code, obj) {
  const b = JSON.stringify(obj);
  res.writeHead(code, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' });
  res.end(b);
}

function serveStatic(res, urlPath) {
  const rel = urlPath === '/' ? 'index.html' : decodeURIComponent(urlPath.replace(/^\/+/, ''));
  const file = path.resolve(DOCS, rel);
  if (!file.startsWith(DOCS + path.sep) && file !== path.join(DOCS, 'index.html')) return sendJson(res, 403, { error: 'outside the served directory' });
  fs.readFile(file, (err, buf) => {
    if (err) { res.writeHead(404, { 'content-type': 'text/plain' }); return res.end('not found'); }
    res.writeHead(200, { 'content-type': MIME[path.extname(file)] || 'application/octet-stream', 'cache-control': 'no-store' });
    res.end(buf);
  });
}

// ---------------------------------------------------------------- request building
function fill(s, payload) {
  const j = JSON.stringify(payload).slice(1, -1);
  return String(s).split('{u}').join(encodeURIComponent(payload)).split('{j}').join(j).split('{p}').join(payload);
}

function buildProbe(vector, probe) {
  const payload = probe.pl === undefined ? '' : probe.pl;
  const pathOut = fill(probe.p, payload);
  let body = probe.body === undefined ? undefined : fill(probe.body, payload);
  const headers = {};
  if (probe.ct) headers['content-type'] = probe.ct;
  if (probe.hd) for (const [k, v] of Object.entries(probe.hd)) headers[k] = fill(v, payload);
  if (probe.repeatHeader) headers['x-long'] = 'A'.repeat(probe.repeatHeader);
  if (probe.headerCheck) headers['cache-control'] = 'no-store';
  if (probe.body === undefined && body !== undefined) body = undefined;
  // A few probes need a body the catalogue only names.
  if (vector.id === 'parse-05') body = '['.repeat(2500) + ']'.repeat(2500);
  if (vector.id === 'parse-01' || vector.id === 'parse-02') body = fill(probe.body || '{p}', payload);
  return { method: probe.m === 'HEAD' ? 'HEAD' : probe.m, path: pathOut, body, headers };
}

// ---------------------------------------------------------------- one request to the gateway
function sendOne(method, reqPath, headers, body, timeoutMs) {
  return new Promise((resolve) => {
    const started = process.hrtime.bigint();
    let settled = false;
    const done = (o) => { if (settled) return; settled = true; resolve(o); };
    const req = http.request({ host: GW_HOST, port: GW_PORT, method, path: reqPath, headers: { ...headers, host: '127.0.0.1:' + GW_PORT, connection: 'close' }, timeout: timeoutMs }, (r) => {
      let text = '';
      r.on('data', (d) => { if (text.length < 8192) text += d.toString('utf8'); });
      r.on('end', () => {
        const ms = Number(process.hrtime.bigint() - started) / 1e6;
        let rule = null, message = null;
        try { const j = JSON.parse(text); rule = j.rule ?? null; message = j.error ?? null; } catch {}
        done({ status: r.statusCode, ms: Math.round(ms * 10) / 10, rule, message, headers: r.headers, body: text.slice(0, 400) });
      });
    });
    req.on('timeout', () => { req.destroy(new Error('timeout')); });
    req.on('error', (e) => { const ms = Number(process.hrtime.bigint() - started) / 1e6; done({ status: 0, ms: Math.round(ms * 10) / 10, error: String(e.message || e) }); });
    if (body !== undefined) req.write(body);
    req.end();
  });
}

function classify(vector, probe, r) {
  if (r.status === 0) return { verdict: 'error', layer: null };
  if (r.status === 403 || r.status === 405 || r.status === 429 || r.status === 503) {
    const rule = r.rule || (r.status === 429 ? 'RATE-LIMIT' : r.status === 405 ? 'METHOD' : r.status === 503 ? 'EMERGENCY' : 'IP-BANNED');
    return { verdict: 'blocked', layer: 'WAF', rule };
  }
  if (r.status >= 500) return { verdict: 'error', layer: 'APP' };
  return { verdict: 'passed', layer: 'APP' };
}

// The gateway keeps its own decision log; read it so the page can show the event that landed
// in the feed the dashboard reads, rather than only the HTTP answer.
function gatewayStatus() {
  return new Promise((resolve) => {
    const req = http.request({ host: GW_HOST, port: GW_PORT, path: '/__sentinel/status', method: 'GET', headers: CTL_TOKEN ? { authorization: 'Bearer ' + CTL_TOKEN } : {}, timeout: 2500 }, (r) => {
      let t = ''; r.on('data', (d) => (t += d)); r.on('end', () => {
        if (r.statusCode !== 200) return resolve({ ok: false, status: r.statusCode, error: r.statusCode === 401 ? 'the gateway needs a control token' : 'HTTP ' + r.statusCode });
        try { const j = JSON.parse(t); resolve({ ok: true, mode: j.mode, stats: j.stats, events: j.events || [] }); }
        catch { resolve({ ok: false, error: 'unreadable status' }); }
      });
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', (e) => resolve({ ok: false, error: String(e.message || e) }));
    req.end();
  });
}

function unbanLoopback() {
  return new Promise((resolve) => {
    const body = JSON.stringify({ ip: GW_HOST });
    const req = http.request({ host: GW_HOST, port: GW_PORT, path: '/__sentinel/unblock', method: 'POST', headers: { 'content-type': 'application/json', authorization: 'Bearer ' + CTL_TOKEN, 'content-length': Buffer.byteLength(body) }, timeout: 2500 }, (r) => {
      r.resume(); r.on('end', () => resolve(r.statusCode === 200));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', () => resolve(false));
    req.write(body); req.end();
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const RATE_DELAY = { low: 700, med: 220, high: 40 };

async function runVector(vectorId, rate) {
  const vector = VECTORS.find((v) => v.id === vectorId);
  if (!vector) return { error: 'unknown vector' };
  if (vector.mode !== 'real') return { error: 'simulation-only vector: ' + (vector.why || '') };
  const startedAt = new Date().toISOString();
  const results = [];
  // Start from a clean address: a ban left by an earlier vector would answer every probe with
  // 403 IP-BANNED and hide what this vector actually does.
  let preCleared = false;
  if (CTL_TOKEN) {
    const st = await gatewayStatus();
    if (st.ok && (st.events || []).length === 0) { /* nothing to clear */ }
    preCleared = await unbanLoopback();
  }
  for (let pi = 0; pi < vector.probes.length; pi++) {
    const probe = vector.probes[pi];
    const built = buildProbe(vector, probe);
    const repeat = Math.max(1, Math.min(140, probe.repeat || 1));
    for (let n = 0; n < repeat; n++) {
      const r = await sendOne(built.method, built.path, built.headers, built.body, 9000);
      const c = classify(vector, probe, r);
      results.push({
        probe: pi + 1, n: n + 1, method: built.method, path: built.path.length > 90 ? built.path.slice(0, 87) + '…' : built.path,
        status: r.status, ms: r.ms, verdict: c.verdict, layer: c.layer, rule: c.rule || null, message: r.message || null,
        headerHit: probe.headerCheck ? probe.headerCheck.filter((h) => r.headers && r.headers[h]).map((h) => h + ': ' + r.headers[h]) : null,
        headerMissing: probe.headerCheck ? probe.headerCheck.filter((h) => !(r.headers && r.headers[h])) : null,
        error: r.error || null,
      });
      if (repeat > 1) await sleep(rate === 'high' ? 15 : 60);
    }
    if (RATE_DELAY[rate]) await sleep(RATE_DELAY[rate]);
  }
  // A vector like brute force is *supposed* to end with the gateway banning this address.
  // On loopback that ban would silently break every later vector, so clear it and say so.
  let banCleared = false;
  if (results.some((r) => r.rule === 'IP-BANNED') && CTL_TOKEN) {
    banCleared = await unbanLoopback();
  }
  const feed = await gatewayStatus();
  const newEvents = feed.ok ? (feed.events || []).filter((e) => e.at >= startedAt && e.kind === 'waf') : [];
  const summary = {
    sent: results.length,
    blocked: results.filter((r) => r.verdict === 'blocked').length,
    passed: results.filter((r) => r.verdict === 'passed').length,
    errors: results.filter((r) => r.verdict === 'error').length,
  };
  // Did the rule that was supposed to stop it actually stop it?
  let coverage = null;
  if (vector.rule && vector.layer === 'WAF') {
    const hit = results.some((r) => r.rule && r.rule.split(' ')[0] === vector.rule);
    coverage = hit ? 'caught' : (summary.blocked ? 'blocked-by-another-rule' : 'missed');
  }
  return { id: vector.id, name: vector.n, target: TARGET, startedAt, results, summary, coverage, expectedRule: vector.rule || null, banCleared, feed: { ok: feed.ok, error: feed.error || null, mode: feed.mode || null, events: newEvents.slice(0, 6) } };
}

// ---------------------------------------------------------------- HTTP server
const server = http.createServer(async (req, res) => {
  const u = new URL(req.url, 'http://127.0.0.1');
  // Same-origin only: a page on another site must not be able to drive the runner.
  const origin = req.headers.origin;
  if (origin && origin !== 'http://127.0.0.1:' + RUNNER_PORT && origin !== 'http://localhost:' + RUNNER_PORT) return sendJson(res, 403, { error: 'cross-origin request refused' });

  if (u.pathname === '/api/health') {
    const feed = await gatewayStatus();
    return sendJson(res, 200, {
      ok: true, mode: 'real', target: TARGET,
      gateway: { reachable: feed.ok || feed.error !== 'timeout', status: feed.ok ? 'up' : feed.error, mode: feed.mode || null, events: feed.ok ? (feed.events || []).length : null },
      vectors: VECTORS.length, families: FAMILIES.length, real: VECTORS.filter((v) => v.mode === 'real').length,
    });
  }
  if (u.pathname === '/api/events') {
    const feed = await gatewayStatus();
    return sendJson(res, 200, feed);
  }
  if (u.pathname === '/api/run' && req.method === 'POST') {
    let body = '';
    req.on('data', (d) => { body += d; if (body.length > 4096) req.destroy(); });
    return req.on('end', async () => {
      let id, rate;
      try { const j = JSON.parse(body); id = j.id; rate = j.rate; } catch { return sendJson(res, 400, { error: 'bad json' }); }
      try { const out = await runVector(String(id), String(rate || 'med')); return sendJson(res, out.error ? 400 : 200, out); }
      catch (e) { return sendJson(res, 500, { error: String(e.message || e) }); }
    });
  }
  if (u.pathname.startsWith('/api/')) return sendJson(res, 404, { error: 'unknown api route' });
  return serveStatic(res, u.pathname);
});

server.listen(RUNNER_PORT, '127.0.0.1', () => {
  console.log('');
  console.log('  Sentinel attack platform - REAL LAB mode');
  console.log('  page    http://127.0.0.1:' + RUNNER_PORT + '/');
  console.log('  target  ' + TARGET + '  (loopback only, fixed)');
  console.log('  ' + (CTL_TOKEN ? 'control token set: the gateway event feed is readable' : 'no SENTINEL_CTL_TOKEN: HTTP results still work, the event feed will not'));
  console.log('');
});
