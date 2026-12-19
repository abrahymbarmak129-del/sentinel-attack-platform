import { RULES, inspect } from './rules.js';

const CAT = window.SENTINEL_CATALOG;
const FAM = new Map(CAT.FAMILIES.map((f) => [f.id, f]));
const $ = (id) => document.getElementById(id);
const SEV = { 1: 'Low', 2: 'Medium', 3: 'High' };
const LAYER_NAME = { WAF: 'WAF rule', 'ML-1': 'Flow model', 'ML-2': 'Request model', APP: 'Application', null: '—' };

const state = { mode: 'sim', gateway: null, family: 'all', q: '', sel: null, rate: 'med', running: false };

/* ---------------------------------------------------------------- mode */
async function detectMode() {
  try {
    const ctl = new AbortController();
    const t = setTimeout(() => ctl.abort(), 1500);
    const r = await fetch('/api/health', { cache: 'no-store', signal: ctl.signal });
    clearTimeout(t);
    if (!r.ok) return;
    const j = await r.json();
    if (j && j.mode === 'real') { state.mode = 'real'; state.gateway = j.gateway; }
  } catch { /* not served by the runner: simulation */ }
}

function paintMode() {
  const pill = $('modePill');
  if (state.mode === 'real') {
    pill.classList.add('real');
    $('modeText').textContent = 'REAL LAB · LIVE';
    $('tgtMode').textContent = 'YOUR GATEWAY';
    $('tgtHost').textContent = state.gateway && state.gateway.target ? state.gateway.target : 'http://127.0.0.1:8787';
    $('tgtCard').classList.add('real');
    const g = state.gateway || {};
    $('tgtNote').innerHTML = g.status === 'up'
      ? 'Loopback only, fixed in the runner: no field on this page can change it. Gateway is up' + (g.mode ? ' in <b>' + esc(g.mode) + '</b> mode' : '') + '. Probes leave the runner, not your browser.'
      : 'Loopback only, fixed in the runner. The gateway did not answer yet (' + esc(g.status || 'no reply') + ') — start it, then run a probe.';
    $('footNote').innerHTML = '<b>Real mode.</b> Each probe is a real HTTP request to your own gateway on this machine. The verdict is the gateway\u2019s own answer; nothing is predicted.';
    $('runBtn').textContent = 'Run against gateway';
    $('runBtn').insertAdjacentHTML('beforeend', ' <span class="k">↵</span>');
  } else {
    $('tgtMode').textContent = 'SIMULATED';
    $('tgtHost').textContent = 'lab.sentinel.local';
    $('tgtNote').innerHTML = 'Fixed target. Every probe is evaluated in this page against the gateway\u2019s own rule set; no request leaves the browser.'
      + '<span class="howto">Real mode: run <b>node runner/server.cjs</b> next to your gateway, then open <b>http://127.0.0.1:8790</b>.</span>';
    $('runBtn').textContent = 'Evaluate rule set';
    $('runBtn').insertAdjacentHTML('beforeend', ' <span class="k">↵</span>');
  }
  $('ruleCount').textContent = RULES.length;
  $('pathWaf').textContent = RULES.length + ' signature rules';
}

/* ---------------------------------------------------------------- helpers */
function esc(s) { return String(s ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c])); }
function fill(s, payload) {
  const j = JSON.stringify(payload).slice(1, -1);
  return String(s).split('{u}').join(encodeURIComponent(payload)).split('{j}').join(j).split('{p}').join(payload);
}
function probeLine(v, p) {
  if (v.mode === 'sim') return p.m + '  ' + p.p;
  const path = fill(p.p, p.pl ?? '');
  return p.m + '  ' + (path.length > 74 ? path.slice(0, 71) + '…' : path);
}

/* ---------------------------------------------------------------- index */
function visible() {
  const q = state.q.trim().toLowerCase();
  return CAT.VECTORS.filter((v) => {
    if (state.family !== 'all' && v.f !== state.family) return false;
    if (!q) return true;
    const fam = FAM.get(v.f);
    const hay = [v.n, v.w, v.id, fam.name, fam.code, v.rule || '', ...(v.probes || []).map((p) => (p.pl ?? p.q ?? ''))].join(' ').toLowerCase();
    return hay.includes(q);
  });
}

function renderIndex() {
  const list = visible();
  const box = $('index');
  const groups = [];
  const byFam = new Map();
  for (const v of list) { if (!byFam.has(v.f)) byFam.set(v.f, []); byFam.get(v.f).push(v); }
  let html = '';
  let n = 0;
  for (const [fid, vecs] of byFam) {
    const f = FAM.get(fid);
    html += '<div class="fam"><span class="fn">' + esc(f.code) + ' · ' + esc(f.name) + '</span><span class="fw">' + esc(f.what) + '</span></div>';
    for (const v of vecs) {
      n++;
      const sel = state.sel === v.id ? 'true' : 'false';
      html += '<button class="row" role="option" data-id="' + v.id + '" aria-selected="' + sel + '">'
        + '<span class="n">' + String(n).padStart(2, '0') + '</span>'
        + '<span class="nm">' + esc(v.n) + '</span>'
        + '<span class="tag ' + (v.mode === 'real' ? 'r' : '') + '">' + (v.mode === 'real' ? 'REAL' : 'SIM') + '</span>'
        + '</button>';
    }
  }
  box.innerHTML = html || '<div class="empty-list">Nothing matches that filter.</div>';
  const real = list.filter((v) => v.mode === 'real').length;
  $('countLine').innerHTML = '<b>' + list.length + '</b> shown · ' + real + ' run for real · ' + (list.length - real) + ' simulation only';
  for (const b of box.querySelectorAll('.row')) b.addEventListener('click', () => select(b.dataset.id));
}

function renderChips() {
  const counts = new Map();
  for (const v of CAT.VECTORS) counts.set(v.f, (counts.get(v.f) || 0) + 1);
  let html = '<button class="chip" data-f="all" aria-pressed="' + (state.family === 'all') + '">All<i>' + CAT.VECTORS.length + '</i></button>';
  for (const f of CAT.FAMILIES) {
    html += '<button class="chip" data-f="' + f.id + '" aria-pressed="' + (state.family === f.id) + '">' + esc(f.code) + '<i>' + (counts.get(f.id) || 0) + '</i></button>';
  }
  const box = $('chips');
  box.innerHTML = html;
  for (const b of box.querySelectorAll('.chip')) b.addEventListener('click', () => {
    state.family = b.dataset.f;
    renderChips(); renderIndex();
  });
}

/* ---------------------------------------------------------------- stage */
function select(id) {
  state.sel = id;
  for (const b of document.querySelectorAll('.row')) b.setAttribute('aria-selected', b.dataset.id === id ? 'true' : 'false');
  renderStage();
  const st = document.getElementById('stage');
  if (st && st.getBoundingClientRect().bottom > window.innerHeight) st.scrollIntoView({ block: 'nearest' });
}

function renderStage() {
  const v = CAT.VECTORS.find((x) => x.id === state.sel);
  $('emptyStage').hidden = !!v;
  $('stageBody').hidden = !v;
  if (!v) { $('ghost').textContent = ''; return; }
  const f = FAM.get(v.f);
  const idx = CAT.VECTORS.indexOf(v) + 1;
  $('ghost').textContent = String(idx).padStart(2, '0');
  $('crumb').innerHTML = 'Vector · ' + String(idx).padStart(2, '0') + ' · <b>' + esc(f.name) + '</b>';
  $('vName').textContent = v.n;
  $('vDesc').textContent = v.w;
  const why = $('vWhy');
  if (v.mode === 'sim') { why.hidden = false; why.innerHTML = '<b>Simulation only.</b> ' + esc(v.why || 'This vector needs a target this page does not have.'); }
  else { why.hidden = true; why.innerHTML = ''; }
  $('vCat').textContent = f.code + ' · ' + f.owasp;
  const modeEl = $('vMode');
  modeEl.textContent = v.mode === 'real' ? 'Real request' : 'Simulation only';
  modeEl.className = v.mode === 'real' ? 'good' : 'bad';
  $('vDet').textContent = v.rule ? (LAYER_NAME[v.layer] || v.layer) + ' · ' + v.rule : (LAYER_NAME[v.layer] || v.layer);
  $('vSev').textContent = SEV[v.sev] || '—';
  $('vProbes').textContent = String(v.probes.length) + (v.probes.some((p) => p.repeat) ? ' ×' + Math.max(...v.probes.map((p) => p.repeat || 1)) : '');
  const p0 = v.probes[0];
  $('payloadNote').textContent = v.mode === 'real' ? (p0.m + ' ' + p0.p) : 'simulated step';
  $('payloadText').textContent = v.mode === 'real'
    ? (p0.m + ' ' + fill(p0.p, p0.pl ?? '') + (p0.body ? '\n' + fill(p0.body, p0.pl ?? '') : ''))
    : (p0.m + ' ' + p0.p + '\n' + (p0.q || ''));
  const run = $('runBtn');
  const sendable = v.mode === 'real';
  run.disabled = state.running || (!sendable && state.mode === 'real');
  run.classList.toggle('sim', !sendable);
  if (state.running) run.textContent = 'Running…';
  else if (state.mode === 'real') run.textContent = sendable ? 'Run against gateway' : 'Simulation only — cannot send';
  else run.textContent = sendable ? 'Evaluate rule set' : 'Simulation only';
  if (!state.running) run.insertAdjacentHTML('beforeend', ' <span class="k">↵</span>');
  for (const node of document.querySelectorAll('.node')) node.classList.toggle('on', node.dataset.layer === v.layer);
}

/* ---------------------------------------------------------------- trace */
function resetTrace() {
  $('trace').innerHTML = '<div class="tr-empty" id="trEmpty">Nothing sent yet. Select a vector and run it to watch each probe get judged.</div>';
  $('sSent').textContent = '0'; $('sBlocked').textContent = '0'; $('sPassed').textContent = '0';
  $('trCount').textContent = '0 probes';
  $('bar').style.width = '0%';
  $('verdict').textContent = 'Idle.';
  $('verdict').className = 'verdict';
}

function addRow(kind, l1, l2, vd, ly) {
  const empty = $('trEmpty');
  if (empty) empty.remove();
  const el = document.createElement('div');
  el.className = 'tr ' + kind;
  el.innerHTML = '<div class="l1">' + l1 + '</div><div class="vd">' + esc(vd) + '</div><div class="l2">' + l2 + '</div><div class="ly">' + esc(ly) + '</div>';
  $('trace').appendChild(el);
  $('trace').scrollTop = $('trace').scrollHeight;
}

function setStats(sent, blocked, passed) {
  $('sSent').textContent = sent; $('sBlocked').textContent = blocked; $('sPassed').textContent = passed;
  $('trCount').textContent = sent + (sent === 1 ? ' probe' : ' probes');
}

/* ---------------------------------------------------------------- run: simulation */
async function runSim(v) {
  resetTrace();
  const total = v.probes.length;
  let sent = 0, blocked = 0, passed = 0;
  if (v.mode === 'sim') {
    for (const p of v.probes) {
      sent++;
      addRow('e', '<b>' + esc(p.m) + '</b> ' + esc(p.p), 'simulated step · nothing was sent', 'SIM', LAYER_NAME[p.l] || p.l || '—');
      setStats(sent, blocked, passed);
      await new Promise((r) => setTimeout(r, 260));
    }
    $('verdict').className = 'verdict';
    $('verdict').innerHTML = '<strong>Simulation only.</strong> ' + esc(v.why || 'This vector needs a target this page does not have.');
    return;
  }
  for (const p of v.probes) {
    const path = fill(p.p, p.pl ?? '');
    const body = p.body === undefined ? '' : fill(p.body, p.pl ?? '');
    const headers = {};
    if (p.hd) for (const [k, val] of Object.entries(p.hd)) headers[k.toLowerCase()] = fill(val, p.pl ?? '');
    const r = inspect({ url: path, body, headers }, 'normal');
    sent++;
    if (r.score >= 70) {
      blocked++;
      const top = r.matches.slice().sort((a, b) => b.score - a.score)[0];
      addRow('b', '<b>' + esc(p.m) + '</b> ' + esc(path.length > 58 ? path.slice(0, 55) + '…' : path), 'rule match · score ' + r.score + ' · would be blocked', 'BLOCKED', top.id);
    } else if (r.score > 0) {
      blocked++;
      addRow('b', '<b>' + esc(p.m) + '</b> ' + esc(path.length > 58 ? path.slice(0, 55) + '…' : path), 'weak match · score ' + r.score + ' · monitored, not blocked', 'MONITOR', r.matches[0].id);
    } else {
      passed++;
      addRow('p', '<b>' + esc(p.m) + '</b> ' + esc(path.length > 58 ? path.slice(0, 55) + '…' : path), 'no WAF rule matches this payload', 'PASSES', LAYER_NAME[v.layer] || v.layer);
    }
    setStats(sent, blocked, passed);
    $('bar').style.width = Math.round((sent / total) * 100) + '%';
    await new Promise((r2) => setTimeout(r2, 240));
  }
  $('bar').style.width = '100%';
  verdictSim(v, sent, blocked, passed);
}

function verdictSim(v, sent, blocked, passed) {
  const el = $('verdict');
  if (v.mode === 'sim') return;
  if (blocked === sent) {
    el.className = 'verdict';
    el.innerHTML = '<strong>Every probe matches a rule.</strong> The rule engine would stop all ' + sent + ' at the WAF. Real mode sends the same bytes at your gateway and shows its answer.';
  } else if (passed > 0) {
    el.className = 'verdict bad';
    el.innerHTML = '<strong>' + passed + ' of ' + sent + ' probes match no WAF rule.</strong> They would reach the application: ' + esc(LAYER_NAME[v.layer] || v.layer) + ' is the layer that has to catch this, not the signature set.';
  } else {
    el.className = 'verdict';
    el.innerHTML = '<strong>' + blocked + ' of ' + sent + '</strong> match only weakly, so the gateway would log them without blocking.';
  }
}

/* ---------------------------------------------------------------- run: real */
async function runReal(v) {
  resetTrace();
  let sent = 0, blocked = 0, passed = 0;
  addRow('e', '<b>Sending</b> ' + esc(v.id), 'to ' + esc(state.gateway && state.gateway.target || '127.0.0.1:8787') + ' · real requests', '…', '');
  let out;
  try {
    const r = await fetch('/api/run', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ id: v.id, rate: state.rate }) });
    out = await r.json();
    if (!r.ok) throw new Error(out.error || 'runner error');
  } catch (e) {
    addRow('e', '<b>Runner error</b>', esc(String(e.message || e)), 'ERROR', '');
    $('verdict').className = 'verdict bad';
    $('verdict').innerHTML = '<strong>The runner could not send.</strong> Is the gateway on ' + esc(state.gateway && state.gateway.target || '127.0.0.1:8787') + ' running?';
    return;
  }
  $('trace').innerHTML = '';
  for (const res of out.results) {
    sent++;
    if (res.verdict === 'blocked') blocked++; else if (res.verdict === 'passed') passed++;
    const kind = res.verdict === 'blocked' ? 'b' : res.verdict === 'passed' ? 'p' : 'e';
    const vd = res.verdict === 'blocked' ? 'BLOCKED' : res.verdict === 'passed' ? 'PASSED' : 'ERROR';
    const l2 = 'HTTP ' + (res.status || '—') + ' · ' + res.ms + ' ms' + (res.rule ? ' · ' + esc(res.rule) : res.message ? ' · ' + esc(res.message) : '') + (res.headerHit && res.headerHit.length ? ' · ' + esc(res.headerHit.join(' · ')) : (res.headerMissing && res.headerMissing.length ? ' · not set: ' + esc(res.headerMissing.join(', ')) : ''));
    addRow(kind, '<b>' + esc(res.method) + '</b> ' + esc(res.path), l2, vd, res.layer ? LAYER_NAME[res.layer] || res.layer : '');
    setStats(sent, blocked, passed);
    $('bar').style.width = Math.round((sent / Math.max(1, out.results.length)) * 100) + '%';
    await new Promise((r2) => setTimeout(r2, 40));
  }
  if (out.banCleared) {
    addRow('e', '<b>Lab ban cleared</b> 127.0.0.1', 'the gateway banned this address (as designed for this vector) · ban lifted with the admin token so the next vector can run', 'UNBANNED', 'operator');
  }
  if (out.feed && out.feed.ok && out.feed.events && out.feed.events.length) {
    const e = out.feed.events[0];
    addRow('e', '<b>Gateway log</b> ' + esc(e.rule || ''), esc(out.feed.events.length + ' new event' + (out.feed.events.length === 1 ? '' : 's') + ' recorded · latest ' + (e.action || '') + ' at ' + (e.at || '').slice(11, 19) + ' · id ' + (e.id || '')), 'LOGGED', 'event feed');
  } else if (out.feed && !out.feed.ok) {
    addRow('e', '<b>Gateway log</b>', esc('not readable: ' + out.feed.error + ' — set SENTINEL_CTL_TOKEN when you start the runner'), 'NO FEED', '');
  }
  verdictReal(v, out);
}

function verdictReal(v, out) {
  const el = $('verdict');
  const s = out.summary;
  if (out.coverage === 'caught') {
    el.className = 'verdict';
    el.innerHTML = '<strong>Blocked by ' + esc(out.expectedRule) + '.</strong> ' + s.blocked + '/' + s.sent + ' requests refused, ' + s.passed + ' reached the app, and the gateway wrote ' + ((out.feed && out.feed.events) ? out.feed.events.length : 0) + ' event(s) to its log.';
  } else if (out.coverage === 'missed') {
    el.className = 'verdict bad';
    el.innerHTML = '<strong>Coverage gap.</strong> Expected ' + esc(out.expectedRule) + ' to stop this; the gateway let ' + s.passed + '/' + s.sent + ' through. That is a real finding, not a bug in the console.';
  } else if (out.coverage === 'blocked-by-another-rule') {
    el.className = 'verdict';
    el.innerHTML = '<strong>Blocked, by a different rule than expected.</strong> Check the trace: the rule id on each row is the one the gateway actually fired.';
  } else if (out.expectedRule === 'BRUTE-FORCE' && s.blocked > 0) {
    el.className = 'verdict';
    el.innerHTML = '<strong>Counted and banned.</strong> The gateway logged each failed login and refused the request after the fifth (' + s.blocked + ' blocked, ' + s.passed + ' answered 401). ' + (out.banCleared ? 'The ban is cleared so the next vector can run.' : 'Clear it with the admin token before the next vector.');
  } else if (s.blocked > 0) {
    el.className = 'verdict';
    el.innerHTML = '<strong>' + s.blocked + '/' + s.sent + ' blocked.</strong> ' + s.passed + ' reached the application. The application is the layer that has to handle those.';
  } else {
    el.className = 'verdict bad';
    el.innerHTML = '<strong>Nothing blocked.</strong> All ' + s.passed + ' requests reached the app. For this vector the signature set has no coverage, and the app is the only defence.';
  }
}

/* ---------------------------------------------------------------- run button */
async function run() {
  const v = CAT.VECTORS.find((x) => x.id === state.sel);
  if (!v || state.running) return;
  if (state.mode === 'real' && v.mode === 'sim') return;
  state.running = true;
  renderStage();
  try {
    if (state.mode === 'real') await runReal(v); else await runSim(v);
  } finally {
    state.running = false;
    renderStage();
  }
}

/* ---------------------------------------------------------------- wiring */
function init() {
  $('q').addEventListener('input', (e) => { state.q = e.target.value; renderIndex(); });
  $('seg').addEventListener('click', (e) => {
    const b = e.target.closest('button[data-rate]');
    if (!b) return;
    state.rate = b.dataset.rate;
    for (const x of $('seg').querySelectorAll('button')) x.setAttribute('aria-pressed', x === b ? 'true' : 'false');
  });
  $('runBtn').addEventListener('click', run);
  $('resetBtn').addEventListener('click', () => { resetTrace(); });
  document.addEventListener('keydown', (e) => {
    if (e.target.tagName === 'INPUT') { if (e.key === 'Escape') e.target.blur(); return; }
    const list = visible();
    const i = list.findIndex((v) => v.id === state.sel);
    if (e.key === '/') { e.preventDefault(); $('q').focus(); return; }
    if (e.key === 'ArrowDown' || e.key === 'j') { e.preventDefault(); select((list[Math.min(list.length - 1, i + 1)] || list[0] || {}).id); }
    else if (e.key === 'ArrowUp' || e.key === 'k') { e.preventDefault(); select((list[Math.max(0, i - 1)] || list[0] || {}).id); }
    else if (e.key === 'Enter') { e.preventDefault(); run(); }
    else if (/^[1-9]$/.test(e.key)) { const t = list[Number(e.key) - 1]; if (t) select(t.id); }
  });
  setInterval(() => {
    const d = new Date();
    $('clock').textContent = d.toTimeString().slice(0, 8);
  }, 1000);
  renderChips();
  renderIndex();
  resetTrace();
  renderStage();
}

detectMode().then(() => {
  paintMode();
  init();
  // Deep link: ?v=<vector id> selects it, &run=1 runs it. Useful for screenshots and demos.
  const qs = new URLSearchParams(location.search);
  const want = qs.get('v');
  if (want && CAT.VECTORS.some((x) => x.id === want)) {
    const v = CAT.VECTORS.find((x) => x.id === want);
    state.family = 'all';
    select(want);
    const row = document.querySelector('.row[data-id="' + want + '"]');
    if (row) row.scrollIntoView({ block: 'center' });
    if (qs.get('run') === '1') setTimeout(run, 250);
  }
});
