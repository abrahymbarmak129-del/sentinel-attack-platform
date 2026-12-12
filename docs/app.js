/* attack-platform console
 *
 * Talks to the C++ console (src/server.cpp). Every row in the results table is
 * a real probe the binary sent; there is no synthetic mode. When the backend
 * is not reachable the page says so instead of inventing data.
 */
(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const DEFAULT_API = 'http://127.0.0.1:8080';

  const state = {
    api: '',
    online: false,
    categories: [],
    selected: new Set(),
    job: null,          // {id, status, total, ...}
    received: 0,        // results already pulled from the backend
    rows: [],           // every result of the current scan
    pollTimer: null,
    startedAt: 0,
    elapsedTimer: null,
  };

  /* ---------------------------------------------------------------- backend */

  function resolveApi() {
    const fromQuery = new URLSearchParams(location.search).get('api');
    if (fromQuery) return fromQuery.replace(/\/$/, '');
    const saved = localStorage.getItem('ap.api');
    if (saved) return saved;
    if (location.protocol.startsWith('http') && !location.hostname.endsWith('github.io')) {
      return location.origin;
    }
    return DEFAULT_API;
  }

  async function api(path, options) {
    const res = await fetch(state.api + path, Object.assign({ cache: 'no-store' }, options));
    const text = await res.text();
    let data = null;
    try { data = text ? JSON.parse(text) : null; } catch (e) { data = null; }
    if (!res.ok) {
      const message = (data && data.error) || (text || res.statusText);
      throw new Error(message);
    }
    return data;
  }

  function setConnection(online, detail) {
    state.online = online;
    const pill = $('connPill');
    pill.className = 'pill ' + (online ? 'live' : 'down');
    $('connLabel').textContent = online ? 'connected' : 'offline';
    $('connHost').textContent = state.api.replace(/^https?:\/\//, '');
    $('offline').hidden = online;
    $('offlineHost').textContent = state.api;
    if (!online && detail) $('formNote').textContent = detail;
    $('run').disabled = !online;
    $('preview').disabled = !online;
  }

  async function checkHealth() {
    try {
      const health = await api('/api/health');
      setConnection(true, '');
      $('resultNote').textContent = `backend v${health.version} · ${health.categories} categories`;
      return health;
    } catch (err) {
      setConnection(false, '');
      $('resultNote').textContent = 'backend offline';
      return null;
    }
  }

  /* ------------------------------------------------------------- categories */

  async function loadCategories() {
    const data = await api('/api/categories');
    state.categories = data.categories || [];
    if (!state.selected.size) {
      state.categories.forEach((c) => state.selected.add(c.id));
    }
    const total = state.categories.reduce((n, c) => n + c.probes, 0);
    $('catCount').textContent = `${state.categories.length} categories · ${total} probes`;
    renderChips();
    const filter = $('filterCat');
    filter.innerHTML = '<option value="">all categories</option>';
    state.categories.forEach((c) => {
      const opt = document.createElement('option');
      opt.value = c.id;
      opt.textContent = c.id;
      filter.appendChild(opt);
    });
  }

  function renderChips() {
    const box = $('chips');
    box.innerHTML = '';
    state.categories.forEach((cat) => {
      const chip = document.createElement('button');
      chip.type = 'button';
      chip.className = 'chip' + (state.selected.has(cat.id) ? ' on' : '');
      chip.title = cat.names.map((n) => n.name).join(', ');
      chip.innerHTML = `<span>${cat.id}</span><span class="n">${cat.probes}</span>`;
      chip.addEventListener('click', () => {
        if (state.selected.has(cat.id)) state.selected.delete(cat.id);
        else state.selected.add(cat.id);
        renderChips();
      });
      box.appendChild(chip);
    });
  }

  /* -------------------------------------------------------------- scan form */

  function scanPayload() {
    return {
      target: $('target').value.trim(),
      categories: [...state.selected],
      concurrency: Number($('conc').value) || 4,
      timeout_ms: Number($('timeout').value) || 5000,
      max_rps: Number($('rps').value) || 8,
      param: $('param').value.trim() || 'id',
      test_path: $('testPath').value.trim() || '/',
      login_path: $('loginPath').value.trim() || '/login',
      redirect_path: $('redirectPath').value.trim() || '/',
      allow_local: $('allowLocal').checked,
    };
  }

  function note(text, bad) {
    const el = $('formNote');
    el.textContent = text || '';
    el.style.color = bad ? 'var(--red)' : '';
  }

  async function startScan() {
    const payload = scanPayload();
    if (!payload.target) { note('enter a target url first', true); $('target').focus(); return; }
    if (!payload.categories.length) { note('select at least one category', true); return; }
    note('starting…');
    try {
      const job = await api('/api/scans', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      note(`scan ${job.id} running against ${job.target}`);
      attachJob(job);
    } catch (err) {
      note(err.message, true);
    }
  }

  async function preview() {
    const payload = scanPayload();
    if (!payload.target) { note('enter a target url first', true); return; }
    try {
      const data = await api('/api/preview', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      const box = $('previewBox');
      box.innerHTML = '';
      const head = document.createElement('div');
      head.className = 'hint';
      head.textContent = `${data.count} probes would be sent to ${data.target}`;
      box.appendChild(head);
      const list = document.createElement('div');
      list.style.marginTop = '10px';
      list.style.maxHeight = '320px';
      list.style.overflow = 'auto';
      data.probes.forEach((p) => {
        const line = document.createElement('div');
        line.className = 'hint';
        line.style.padding = '2px 0';
        line.textContent = `${p.method} ${p.url}`;
        line.title = p.name;
        list.appendChild(line);
      });
      box.appendChild(list);
      note('');
    } catch (err) {
      note(err.message, true);
    }
  }

  /* ----------------------------------------------------------------- results */

  function attachJob(job) {
    state.job = job;
    state.received = 0;
    state.rows = [];
    state.startedAt = Date.now();
    $('rows').innerHTML = '<tr><td colspan="8"><div class="empty">waiting for the first probe…</div></td></tr>';
    $('stop').disabled = false;
    $('exportJson').disabled = true;
    $('exportCsv').disabled = true;
    $('s-total').textContent = job.total ? ` / ${job.total}` : '';
    renderStats();
    pollJob();
    startElapsed();
  }

  function startElapsed() {
    clearInterval(state.elapsedTimer);
    state.elapsedTimer = setInterval(() => {
      if (!state.job) return;
      if (state.job.status === 'running' || state.job.status === 'queued') {
        $('s-elapsed').textContent = ((Date.now() - state.startedAt) / 1000).toFixed(1) + 's';
      }
    }, 100);
  }

  function renderStats() {
    const job = state.job;
    if (!job) return;
    $('s-sent').childNodes[0].nodeValue = String(job.sent || 0);
    $('s-total').textContent = job.total ? ` / ${job.total}` : '';
    $('s-blocked').textContent = job.blocked || 0;
    $('s-passed').textContent = job.passed || 0;
    $('s-status').textContent = job.status;
    $('s-status').className = 'v ' + (job.status === 'done' ? 'st-ok' : job.status === 'error' ? 'st-bad' : '');
    const pct = job.total ? Math.min(100, (job.sent / job.total) * 100) : 0;
    $('progress').style.width = pct + '%';
    $('resultNote').textContent = `${job.id} · ${job.target}`;
  }

  async function pollJob() {
    clearTimeout(state.pollTimer);
    if (!state.job) return;
    try {
      const [job, chunk] = await Promise.all([
        api('/api/scans/' + state.job.id),
        api('/api/scans/' + state.job.id + '/results?since=' + state.received),
      ]);
      state.job = job;
      if (chunk.results && chunk.results.length) {
        chunk.results.forEach((r) => state.rows.push(r));
        state.received += chunk.results.length;
        renderRows();
      }
      renderStats();
      if (job.status === 'running' || job.status === 'queued') {
        state.pollTimer = setTimeout(pollJob, 400);
      } else {
        finishScan();
      }
    } catch (err) {
      note(err.message, true);
      state.pollTimer = setTimeout(pollJob, 1500);
    }
  }

  function finishScan() {
    const job = state.job;
    $('stop').disabled = true;
    clearInterval(state.elapsedTimer);
    $('exportJson').disabled = false;
    $('exportCsv').disabled = false;
    const elapsed = ((Date.now() - state.startedAt) / 1000).toFixed(1);
    $('s-elapsed').textContent = elapsed + 's';
    note(job.status === 'cancelled'
      ? `scan ${job.id} stopped after ${job.sent} probes`
      : `scan ${job.id} finished: ${job.sent} probes, ${job.blocked} looked blocked`);
    loadScans();
  }

  function stateOf(row) {
    if (row.error) return 'error';
    return row.blocked ? 'blocked' : 'passed';
  }

  function matches(row) {
    const cat = $('filterCat').value;
    const st = $('filterState').value;
    const text = $('filterText').value.trim().toLowerCase();
    if (cat && row.category !== cat) return false;
    if (st && stateOf(row) !== st) return false;
    if (text) {
      const hay = (row.url + ' ' + row.probe + ' ' + row.category).toLowerCase();
      if (!hay.includes(text)) return false;
    }
    return true;
  }

  function renderRows() {
    const body = $('rows');
    const visible = state.rows.filter(matches);
    if (!visible.length) {
      body.innerHTML = '<tr><td colspan="8"><div class="empty">No rows match this filter.</div></td></tr>';
      return;
    }
    const frag = document.createDocumentFragment();
    visible.slice(-400).forEach((row) => {
      const tr = document.createElement('tr');
      const st = stateOf(row);
      const statusClass = row.error ? 'st-err' : row.status >= 500 ? 'st-bad' : row.status >= 400 ? 'st-warn' : 'st-ok';
      const cells = [
        ['mono', String(row.i + 1)],
        ['', row.category],
        ['', row.probe],
        ['', row.method],
        [statusClass, row.error ? 'ERR' : String(row.status)],
        ['', ''],
        ['mono', String(row.elapsed_ms)],
        ['url', row.url],
      ];
      cells.forEach(([cls, text], idx) => {
        const td = document.createElement('td');
        if (cls) td.className = cls;
        if (idx === 5) {
          const badge = document.createElement('span');
          badge.className = 'badge ' + st;
          badge.textContent = st;
          td.appendChild(badge);
          if (row.error) td.title = row.error;
        } else {
          td.textContent = text;
        }
        tr.appendChild(td);
      });
      frag.appendChild(tr);
    });
    body.innerHTML = '';
    body.appendChild(frag);
  }

  async function loadScans() {
    try {
      const data = await api('/api/scans');
      const list = data.scans || [];
      const box = $('scans');
      if (!list.length) {
        box.innerHTML = '<div class="empty">No scans on this console yet.</div>';
        return;
      }
      box.innerHTML = '';
      list.forEach((job) => {
        const row = document.createElement('div');
        row.className = 'scan' + (state.job && state.job.id === job.id ? ' active' : '');
        row.innerHTML = `<span class="id">${job.id}</span><span class="t" title="${job.target}">${job.target}</span><span class="s">${job.status}</span>`;
        row.addEventListener('click', async () => {
          const full = await api('/api/scans/' + job.id);
          state.job = full;
          state.rows = [];
          state.received = 0;
          $('rows').innerHTML = '<tr><td colspan="8"><div class="empty">loading results…</div></td></tr>';
          const chunk = await api('/api/scans/' + job.id + '/results?since=0');
          state.rows = chunk.results || [];
          state.received = state.rows.length;
          renderRows();
          renderStats();
          $('exportJson').disabled = false;
          $('exportCsv').disabled = false;
          $('stop').disabled = full.status !== 'running';
          loadScans();
        });
        box.appendChild(row);
      });
    } catch (err) {
      $('scans').innerHTML = '<div class="empty">could not load the scan list</div>';
    }
  }

  async function stopScan() {
    if (!state.job) return;
    try {
      await api('/api/scans/' + state.job.id + '/cancel', { method: 'POST' });
      note('stopping after the probes already in flight…');
    } catch (err) {
      note(err.message, true);
    }
  }

  function download(kind) {
    if (!state.job) return;
    window.open(state.api + '/api/scans/' + state.job.id + (kind === 'csv' ? '/report.csv' : '/report.json'), '_blank');
  }

  /* -------------------------------------------------------------------- init */

  async function connect() {
    state.api = resolveApi();
    $('apiInput').value = state.api;
    const health = await checkHealth();
    if (health) {
      try { await loadCategories(); } catch (e) { /* leave chips empty */ }
      loadScans();
    }
  }

  $('run').addEventListener('click', startScan);
  $('preview').addEventListener('click', preview);
  $('stop').addEventListener('click', stopScan);
  $('exportJson').addEventListener('click', () => download('json'));
  $('exportCsv').addEventListener('click', () => download('csv'));
  ['filterCat', 'filterState'].forEach((id) => $(id).addEventListener('change', renderRows));
  $('filterText').addEventListener('input', renderRows);
  $('apiSave').addEventListener('click', () => {
    const value = $('apiInput').value.trim().replace(/\/$/, '');
    if (!value) return;
    localStorage.setItem('ap.api', value);
    connect();
  });
  $('target').addEventListener('keydown', (e) => { if (e.key === 'Enter') startScan(); });

  connect();
  setInterval(checkHealth, 5000);
})();
