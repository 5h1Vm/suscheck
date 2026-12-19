'use strict';

// SusCheck dashboard. Report contents (file names, package metadata, LLM text) are attacker-influenced,
// so the DOM is built with textContent only, never innerHTML. The server's CSP backs this up.

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
const SEV_RANK = Object.fromEntries(SEVERITIES.map((s, i) => [s, i]));
const FLAG_IDS = ['ai', 'ai_deep', 'vt', 'dependency_check', 'trivy', 'grype', 'mcp_dynamic',
  'mcp_only', 'nuclei', 'zap', 'openvas', 'upload_vt', 'verbose'];
const PREFS_KEY = 'suscheck.dashboard.prefs.v3';
const MAX_UPLOAD_BYTES = 20 * 1024 * 1024;
const PAGE_SIZE = 200;

const VERDICTS = {
  clear: { cls: 'v-clear', icon: '✓', text: 'Clear: no significant risk found' },
  caution: { cls: 'v-caution', icon: '!', text: 'Caution: minor issues, check the findings' },
  hold: { cls: 'v-hold', icon: '!', text: 'Hold: review before you use this' },
  abort: { cls: 'v-abort', icon: '✕', text: 'Abort: do not use, strong signs of dangerous code' },
};

// Pipeline phases (modules_ran) and the finding.module prefixes their engines report under.
const PHASES = [
  { id: 'tier0', label: 'Hash & reputation', engines: ['tier0', 'virustotal', 'hash'] },
  { id: 'supply_chain', label: 'Supply chain', engines: ['trust_engine', 'supply_chain', 'typosquat', 'dependency_check', 'osv', 'grype', 'trivy'] },
  { id: 'package_artifact', label: 'Package contents', engines: ['package'] },
  { id: 'code', label: 'Source code', engines: ['code_scanner', 'semgrep', 'bandit', 'layer'] },
  { id: 'config', label: 'Configuration & IaC', engines: ['checkov', 'kics', 'config'] },
  { id: 'repo', label: 'Repository', engines: ['gitleaks', 'repo', 'governance'] },
  { id: 'mcp', label: 'MCP server', engines: ['mcp'] },
  { id: 'ai_review', label: 'LLM source review', engines: ['ai_review'] },
  { id: 'ai_triage', label: 'LLM finding triage', engines: [] },
];
const ENGINE_NAMES = {
  tier0: 'Hash reputation', trust_engine: 'Package trust', gitleaks: 'Gitleaks', bandit: 'Bandit',
  semgrep: 'Semgrep', checkov: 'Checkov', kics: 'KICS', governance: 'Repository governance',
  ai_review: 'LLM review', 'code_scanner.network': 'Network indicators', 'code_scanner.entropy': 'High-entropy strings',
  'code_scanner.encoded_strings': 'Encoded strings', 'code_scanner.credentials': 'Hard-coded credentials',
  'code_scanner.plugin_loader': 'Dynamic code loading',
};

const state = { report: null, reportId: null, logs: {}, page: 1, expanded: new Set(), mode: 'path', busy: false };
const $ = (id) => document.getElementById(id);

// ── DOM helper: h('div', {class: 'x', onclick: fn}, 'text', child, [more]) ──
function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (value === null || value === undefined || value === false) continue;
    if (key === 'class') el.className = value;
    else if (key.startsWith('on')) el.addEventListener(key.slice(2), value);
    else el.setAttribute(key, value === true ? '' : String(value));
  }
  append(el, children);
  return el;
}
function append(el, children) {
  for (const child of children.flat(Infinity)) {
    if (child === null || child === undefined || child === false) continue;
    el.append(child instanceof Node ? child : document.createTextNode(String(child)));
  }
  return el;
}
function fill(el, ...children) { el.replaceChildren(); return append(el, children); }

const stripMarkup = (t) => String(t ?? '').replace(/\[\/?[a-z0-9 _#]*\]/gi, '').trim();
const basename = (p) => String(p || '').split(/[\\/]/).filter(Boolean).pop() || '';
const sevOf = (f) => (SEVERITIES.includes(String(f.severity).toLowerCase()) ? String(f.severity).toLowerCase() : 'info');
const engineName = (m) => ENGINE_NAMES[m] || String(m || 'unknown').replace(/[._]/g, ' ').replace(/^\w/, (c) => c.toUpperCase());

function verdictKey(report) {
  const v = String(report?.verdict || '').toLowerCase();
  if (v === 'secure') return 'clear';
  if (VERDICTS[v]) return v;
  const s = Number(report?.pri_score ?? 0);
  return s <= 15 ? 'clear' : s <= 40 ? 'caution' : s <= 70 ? 'hold' : 'abort';
}

function timeAgo(epochSec) {
  const s = Math.max(0, Math.round(Date.now() / 1000 - epochSec));
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return new Date(epochSec * 1000).toLocaleString();
}

async function fetchJson(url, options = {}) {
  const res = await fetch(url, { cache: 'no-store', ...options });
  let body = null;
  try { body = await res.json(); } catch { body = null; }
  return { ok: res.ok, status: res.status, body };
}

// ── Routing: #  |  #recent  |  #report=<id>  |  #report=local ─────────────
async function route() {
  const hash = location.hash.slice(1);
  if (hash.startsWith('report=')) {
    const id = decodeURIComponent(hash.slice(7));
    if (id === 'local' && state.report) return showReport();
    if (id === state.reportId && state.report) return showReport();
    const { ok, body } = id === 'latest' ? await fetchJson('/report.json') : await fetchJson(`/reports/${encodeURIComponent(id)}`);
    if (ok && body && Array.isArray(body.findings)) {
      setReport(body, id);
      return showReport();
    }
    showHome();
    showError(body?.message || 'That report is no longer available.');
    return undefined;
  }
  showHome();
  if (hash === 'recent') $('recent').scrollIntoView({ block: 'start' });
  return undefined;
}

function showHome() {
  $('view-report').hidden = true;
  $('view-home').hidden = false;
  document.title = 'SusCheck';
  loadRecent().catch(console.error);
}

function showReport() {
  $('view-home').hidden = true;
  $('view-report').hidden = false;
  renderReport();
  window.scrollTo(0, 0);
}

// ── Home: mode tabs, options, scan ────────────────────────────────────────
const MODES = {
  path: { placeholder: './my-project   or   /home/user/app/setup.py', hint: 'A local file or folder, relative to the folder the dashboard was started from.' },
  package: { placeholder: 'requests', hint: 'The package is downloaded into a temporary folder and inspected; it is never installed.' },
  repo: { placeholder: 'https://github.com/owner/repo', hint: 'Repositories are shallow-cloned into a temporary folder. Plain URLs get a remote web check.' },
  upload: { placeholder: '', hint: '' },
};

function setMode(mode) {
  state.mode = mode;
  for (const tab of document.querySelectorAll('#mode-tabs .tab')) {
    const active = tab.dataset.mode === mode;
    tab.classList.toggle('active', active);
    tab.setAttribute('aria-selected', String(active));
  }
  $('scan-form').hidden = mode === 'upload';
  $('dropzone').hidden = mode !== 'upload';
  $('ecosystem').hidden = mode !== 'package';
  $('target').placeholder = MODES[mode].placeholder;
  $('mode-hint').textContent = MODES[mode].hint;
  $('mode-hint').hidden = !MODES[mode].hint;
  hideError();
}

function buildTarget() {
  const raw = $('target').value.trim();
  if (state.mode !== 'package' || !raw) return raw;
  const name = raw.replace(/^(pypi|npm):/i, '');
  return $('ecosystem').value === 'npm' ? `npm:${name}` : name;
}

function savePrefs() {
  const prefs = { profile: $('profile').value, timeout: $('timeout').value, flags: {} };
  for (const id of FLAG_IDS) if (id !== 'upload_vt') prefs.flags[id] = $(`flag-${id}`).checked;
  try { localStorage.setItem(PREFS_KEY, JSON.stringify(prefs)); } catch { /* storage disabled */ }
}

function loadPrefs() {
  let prefs = null;
  try { prefs = JSON.parse(localStorage.getItem(PREFS_KEY) || 'null'); } catch { prefs = null; }
  if (!prefs) return;
  if (prefs.profile) $('profile').value = prefs.profile;
  if (prefs.timeout) $('timeout').value = prefs.timeout;
  for (const id of FLAG_IDS) {
    if (id !== 'upload_vt' && typeof prefs.flags?.[id] === 'boolean') $(`flag-${id}`).checked = prefs.flags[id];
  }
}

function syncDependentToggles() {
  const pairs = [['ai_deep', 'ai'], ['upload_vt', 'vt']];
  for (const [child, parent] of pairs) {
    const input = $(`flag-${child}`);
    input.disabled = !$(`flag-${parent}`).checked;
    if (input.disabled && child === 'upload_vt') input.checked = false;
    input.closest('label').classList.toggle('disabled', input.disabled);
  }
}

function collectFlags() {
  const flags = {};
  for (const id of FLAG_IDS) flags[id] = $(`flag-${id}`).checked && !$(`flag-${id}`).disabled;
  return flags;
}

function showError(msg) { $('form-error').textContent = msg; $('form-error').hidden = false; }
function hideError() { $('form-error').hidden = true; }

let tick = null;
function setBusy(busy, label = '') {
  state.busy = busy;
  $('scan-btn').disabled = busy;
  $('upload-input').disabled = busy;
  $('dropzone').classList.toggle('disabled', busy);
  for (const tab of document.querySelectorAll('#mode-tabs .tab')) tab.disabled = busy;
  $('progress').hidden = !busy;
  clearInterval(tick);
  if (!busy) return;
  const started = Date.now();
  const llm = $('flag-ai').checked && $('flag-ai_deep').checked;
  const update = () => {
    const secs = Math.round((Date.now() - started) / 1000);
    $('progress-text').textContent = `${label} ${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, '0')}`
      + (llm ? ' · LLM review of a whole package or repository can take a few minutes.' : '');
  };
  update();
  tick = setInterval(update, 1000);
}

async function runScan(upload = null, overrideTarget = null) {
  if (state.busy) return;
  const target = overrideTarget ?? buildTarget();
  if (!target && !upload) {
    showError('Enter something to scan.');
    $('target').focus();
    return;
  }
  hideError();
  savePrefs();
  const payload = { target: target || '', profile: $('profile').value, timeout_seconds: Number($('timeout').value), flags: collectFlags() };
  if (upload) payload.upload = upload;

  setBusy(true, `Scanning ${upload ? upload.name : target}…`);
  try {
    const { ok, status, body } = await fetchJson('/scan', {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload),
    });
    setBusy(false);
    if (!ok || !body?.report) {
      const tail = body?.stdout ? `\n\n${body.stdout.split('\n').slice(-8).join('\n')}` : '';
      showError(`${body?.message || `Scan failed (HTTP ${status}).`}${tail}`);
      return;
    }
    const id = basename(body.report_path) || 'local';
    state.logs[id] = body.stdout || '';
    setReport(body.report, id);
    location.hash = `report=${encodeURIComponent(id)}`;
  } catch (err) {
    setBusy(false);
    showError(`Could not reach the dashboard server (${err.message}). Is "suscheck dashboard" still running?`);
  }
}

function readFileAsBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result).split(',')[1] || '');
    reader.onerror = () => reject(reader.error);
    reader.readAsDataURL(file);
  });
}

async function scanFile(file) {
  if (!file) return;
  if (file.size > MAX_UPLOAD_BYTES) { showError(`${file.name} is larger than 20 MB.`); return; }
  await runScan({ name: file.name, content_b64: await readFileAsBase64(file) });
}

async function loadRecent() {
  const body = $('recent-body');
  const res = await fetchJson('/reports').catch(() => ({ ok: false }));
  const items = res.ok ? res.body?.reports || [] : [];
  if (!items.length) {
    fill(body, h('tr', {}, h('td', { colspan: 6, class: 'empty' }, res.ok ? 'No scans yet. Results of scans run here are kept for 24 hours.' : 'Could not load recent scans.')));
    return;
  }
  fill(body, items.map((r) => {
    const vk = verdictKey(r);
    const open = () => { location.hash = `report=${encodeURIComponent(r.id)}`; };
    return h('tr', { class: 'click', tabindex: 0, onclick: open, onkeydown: (e) => { if (e.key === 'Enter') open(); } },
      h('td', { class: 'target-cell' }, r.target || '(upload)'),
      h('td', { class: 'nowrap hide-sm' }, String(r.artifact_type || '–').toLowerCase()),
      h('td', {}, h('span', { class: `pill ${VERDICTS[vk].cls}` }, vk.toUpperCase())),
      h('td', { class: 'num' }, Math.round(Number(r.pri_score ?? 0))),
      h('td', { class: 'num hide-sm' }, r.total_findings ?? '–'),
      h('td', { class: 'nowrap muted hide-sm' }, r.scanned_at ? timeAgo(r.scanned_at) : '–'));
  }));
}

async function loadStatus() {
  const { ok, body } = await fetchJson('/healthz').catch(() => ({ ok: false }));
  const line = $('status-line');
  if (!ok || !body) { fill(line, h('span', { class: 'off' }, 'Server not reachable')); return; }
  const llm = body.ai_provider && body.ai_provider !== 'none';
  fill(line,
    h('span', { class: llm ? 'on' : 'off', title: body.ai_model || '' }, llm ? `LLM: ${body.ai_provider}` : 'LLM: off'),
    h('span', { class: body.vt_configured ? 'on' : 'off' }, body.vt_configured ? 'VirusTotal: on' : 'VirusTotal: no key'),
    h('span', { class: 'ver' }, `v${body.version || '?'}`));
}

// ── Report ─────────────────────────────────────────────────────────────────
function setReport(report, id) {
  state.report = report;
  state.reportId = id;
  state.page = 1;
  state.expanded.clear();
  $('search').value = '';
  $('sev-filter').value = '';
  $('module-filter').value = '';
}

function renderReport() {
  const r = state.report;
  document.title = `${verdictKey(r).toUpperCase()} · ${basename(r.target) || 'report'} · SusCheck`;
  renderSummary(r);
  renderChecks(r);
  renderModuleFilter(r);
  renderFindings();
  renderReview(r);
  renderScore(r);
  $('scan-log').textContent = state.logs[state.reportId] || 'No log: this report was not produced by a scan from this page.';
  const visible = r.findings.filter((f) => !f.ai_false_positive);
  const worst = visible.reduce((m, f) => Math.min(m, SEV_RANK[sevOf(f)]), 9);
  const badge = $('tab-findings-count');
  badge.textContent = String(visible.length);
  badge.className = `badge${worst <= 1 ? ' red' : ''}`;
}

function renderSummary(r) {
  const vk = verdictKey(r);
  const v = VERDICTS[vk];
  const score = Math.max(0, Math.min(100, Math.round(Number(r.pri_score ?? 0))));
  $('score-box').className = `score-box s-${v.cls}`;
  $('ring').style.strokeDasharray = `${Math.max(score, 0.5)} 100`;
  $('score').textContent = String(score);
  fill($('verdict-line'), h('span', { class: 'icon', 'aria-hidden': 'true' }, v.icon), v.text);
  $('verdict-line').className = `verdict-line ${v.cls}`;
  $('target-name').textContent = r.target || '(unknown target)';

  const tags = [h('span', { class: 'tag' }, String(r.artifact_type || 'unknown').toLowerCase())];
  tags.push(r.coverage_complete ? h('span', { class: 'tag ok' }, 'full coverage') : h('span', { class: 'tag warn' }, 'partial coverage'));
  const review = r.findings.filter((f) => f.needs_human_review && !f.ai_false_positive).length;
  if (review) tags.push(h('span', { class: 'tag warn' }, `${review} need human review`));
  if (r.findings.some((f) => f.finding_id === 'AI-REVIEW-MALICIOUS')) tags.push(h('span', { class: 'tag bad' }, 'LLM: malicious code'));
  const vt = r.vt_result;
  if (vt && typeof vt === 'object' && vt.found) {
    const det = Number(vt.detection_count ?? 0);
    tags.push(h('span', { class: `tag ${det ? 'bad' : 'ok'}` }, `VirusTotal ${det}/${vt.total_engines ?? '?'}`));
  }
  const ws = Number(r.weakness_score ?? 0);
  if (ws > 0) {
    const lvl = String(r.weakness_level || 'low');
    tags.push(h('span', { class: `tag ${WEAKNESS_TAG[lvl] || ''}`, title: 'Code Weakness score: SAST, CVE and misconfiguration findings. Reported separately from the risk score.' }, `code weakness ${Math.round(ws)} · ${lvl}`));
  }
  fill($('tags'), tags);

  const meta = [
    ['Findings', String(r.findings.length)],
    ['Critical / high', `${r.findings.filter((f) => sevOf(f) === 'critical').length} / ${r.findings.filter((f) => sevOf(f) === 'high').length}`],
    ['Duration', r.scan_duration != null ? `${Number(r.scan_duration).toFixed(1)} s` : '–'],
    ['Policy', String(r.policy_action || '–')],
  ];
  if (r.trust_score != null) meta.push(['Package trust', `${Number(r.trust_score).toFixed(1)} / 10`]);
  if (vt && typeof vt === 'object' && !vt.found) meta.push(['VirusTotal', 'hash not known']);
  fill($('meta'), meta.map(([k, val]) => h('div', {}, h('dt', {}, k), h('dd', { title: val }, val))));
}

function phaseFor(module) {
  const m = String(module || '').toLowerCase();
  return PHASES.find((p) => p.engines.some((e) => m === e || m.startsWith(`${e}.`) || m.startsWith(e))) || null;
}

function renderChecks(r) {
  const byEngine = new Map();
  for (const f of r.findings) {
    const key = f.module || 'unknown';
    if (!byEngine.has(key)) byEngine.set(key, []);
    byEngine.get(key).push(f);
  }
  const ran = new Set(r.modules_ran || []);
  const skipped = new Set(r.modules_skipped || []);
  const failed = new Set(r.modules_failed || []);
  const phaseIds = [...new Set([...PHASES.map((p) => p.id), ...ran, ...skipped, ...failed])];
  const groups = [];
  let flaggedEngines = 0;
  let totalRows = 0;

  const engineRow = (module, findings) => {
    const real = findings.filter((f) => !f.ai_false_positive);
    const worst = real.length ? SEVERITIES[Math.min(...real.map((f) => SEV_RANK[sevOf(f)]))] : null;
    if (worst && worst !== 'info') flaggedEngines += 1;
    totalRows += 1;
    let label;
    if (!real.length) label = `${findings.length} likely false positive${findings.length > 1 ? 's' : ''}`;
    else label = `${real.length} finding${real.length > 1 ? 's' : ''} · ${worst}`;
    // Dismissed by LLM triage is not the same as verified clean: show it neutral, never green.
    const cls = !real.length ? 'info' : worst;
    return h('div', { class: 'engine' },
      h('span', { class: 'engine-name', title: module }, engineName(module)),
      h('button', { class: `engine-result ${cls}`, type: 'button', title: 'Show these findings', onclick: () => openFindingsFor(module) },
        h('i', { class: `dot s-${cls === 'critical' ? 'high' : cls}` }), label));
  };
  const statusRow = (name, cls, text) => {
    totalRows += 1;
    return h('div', { class: 'engine' }, h('span', { class: 'engine-name' }, name),
      h('span', { class: `engine-result ${cls}` }, h('i', { class: `dot s-${cls}` }), text));
  };

  // Worst first, like a scanner's detection list: severity of real (not dismissed) findings, then count.
  const rankOf = (m) => {
    const real = byEngine.get(m).filter((f) => !f.ai_false_positive);
    return real.length ? Math.min(...real.map((f) => SEV_RANK[sevOf(f)])) : 9;
  };
  const byWorstFirst = (a, b) => rankOf(a) - rankOf(b) || byEngine.get(b).length - byEngine.get(a).length || a.localeCompare(b);
  const used = new Set();
  for (const id of phaseIds) {
    const phase = PHASES.find((p) => p.id === id) || { id, label: id.replace(/_/g, ' '), engines: [id] };
    const engines = [...byEngine.keys()].filter((m) => !used.has(m) && phaseFor(m)?.id === phase.id);
    engines.forEach((m) => used.add(m));
    if (!ran.has(id) && !skipped.has(id) && !failed.has(id) && !engines.length) continue;
    const rows = engines.sort(byWorstFirst).map((m) => engineRow(m, byEngine.get(m)));
    let status = null;
    if (failed.has(id)) status = statusRow(phase.label, 'high', 'Failed');
    else if (skipped.has(id) && !engines.length) status = statusRow(phase.label, 'skip', 'Not run');
    else if (id === 'ai_triage') {
      const fp = r.findings.filter((f) => f.ai_false_positive).length;
      status = statusRow('Triage', 'info', fp ? `${fp} marked likely false positive` : 'Applied, nothing dismissed');
    } else if (!engines.length) status = statusRow(phase.label, 'clean', 'No findings');
    groups.push(h('div', { class: 'phase' },
      h('div', { class: 'phase-title' }, h('span', {}, phase.label)),
      h('div', { class: 'engines' }, rows, status)));
  }
  const other = [...byEngine.keys()].filter((m) => !used.has(m));
  if (other.length) {
    groups.push(h('div', { class: 'phase' }, h('div', { class: 'phase-title' }, h('span', {}, 'Other engines')),
      h('div', { class: 'engines' }, other.sort(byWorstFirst).map((m) => engineRow(m, byEngine.get(m))))));
  }
  fill($('checks'), groups);
  $('checks-title').textContent = flaggedEngines
    ? `${flaggedEngines} of ${totalRows} checks reported issues`
    : `No check reported issues (${totalRows} checks)`;

  const notes = (r.coverage_notes || []).map(stripMarkup).filter((n) => n && !/^MCP-PHASE-[CD]/.test(n));
  fill($('coverage-notes'), notes.length && !r.coverage_complete
    ? [h('div', { class: 'alert warn' }, 'Coverage is partial: some checks did not run, so a low score is less certain.'),
      h('ul', { class: 'notes' }, notes.map((n) => h('li', {}, n)))]
    : null);
}

function selectTab(name) {
  for (const t of document.querySelectorAll('#report-tabs .rtab')) {
    const active = t.dataset.tab === name;
    t.classList.toggle('active', active);
    t.setAttribute('aria-selected', String(active));
  }
  for (const p of document.querySelectorAll('.tab-panel')) p.hidden = p.dataset.panel !== name;
}

function openFindingsFor(module) {
  $('module-filter').value = module;
  $('sev-filter').value = '';
  $('search').value = '';
  const onlyFp = state.report.findings.filter((f) => f.module === module).every((f) => f.ai_false_positive);
  if (onlyFp) $('hide-fp').checked = false;
  state.page = 1;
  renderFindings();
  selectTab('findings');
}

function renderModuleFilter(r) {
  const modules = [...new Set(r.findings.map((f) => f.module || 'unknown'))].sort();
  fill($('module-filter'), h('option', { value: '' }, 'All engines'), modules.map((m) => h('option', { value: m }, engineName(m))));
}

function filteredFindings() {
  const q = $('search').value.trim().toLowerCase();
  const sev = $('sev-filter').value;
  const mod = $('module-filter').value;
  const hideFp = $('hide-fp').checked;
  return state.report.findings
    .map((f, i) => ({ f, key: `${i}` }))
    .filter(({ f }) => (!sev || sevOf(f) === sev) && (!mod || (f.module || 'unknown') === mod) && (!hideFp || !f.ai_false_positive))
    .filter(({ f }) => !q || [f.title, f.finding_id, f.file_path, f.description].some((v) => String(v || '').toLowerCase().includes(q)))
    .sort((a, b) => SEV_RANK[sevOf(a.f)] - SEV_RANK[sevOf(b.f)] || (b.f.confidence ?? 0) - (a.f.confidence ?? 0));
}

function renderFindings() {
  if (!state.report) return;
  const list = filteredFindings();
  const shown = list.slice(0, state.page * PAGE_SIZE);
  const total = state.report.findings.length;
  const fp = state.report.findings.filter((f) => f.ai_false_positive).length;
  $('findings-count').textContent = `${list.length} of ${total}` + ($('hide-fp').checked && fp ? ` · ${fp} likely false positives hidden` : '');
  const rows = [];
  for (const { f, key } of shown) {
    const open = state.expanded.has(key);
    const toggle = () => { if (open) state.expanded.delete(key); else state.expanded.add(key); renderFindings(); };
    const loc = f.file_path ? `${basename(f.file_path)}${f.line_number ? `:${f.line_number}` : ''}` : '–';
    rows.push(h('tr', {
      class: `click${f.ai_false_positive ? ' fp' : ''}`, tabindex: 0, 'aria-expanded': String(open),
      onclick: toggle, onkeydown: (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); } },
    },
    h('td', {}, h('span', { class: `pill sev-${sevOf(f)}` }, sevOf(f))),
    h('td', {}, h('div', { class: 'f-title' }, f.title || f.finding_id), h('div', { class: 'f-id' }, f.finding_id,
      f.needs_human_review && !f.ai_false_positive ? ' · needs review' : '', f.ai_false_positive ? ' · likely false positive' : '')),
    h('td', { class: 'nowrap hide-sm' }, engineName(f.module)),
    h('td', { class: 'loc', title: f.file_path || '' }, loc),
    h('td', { class: 'num hide-sm' }, f.confidence != null ? `${Math.round(Number(f.confidence) * 100)}%` : '–')));
    if (open) rows.push(detailRow(f));
  }
  if (!rows.length) rows.push(h('tr', {}, h('td', { colspan: 5, class: 'empty' }, total ? 'No findings match these filters.' : 'No findings.')));
  fill($('findings-body'), rows);
  $('findings-more').hidden = shown.length >= list.length;
  $('more-btn').textContent = `Show more (${list.length - shown.length} left)`;
}

function detailRow(f) {
  const block = (label, content, pre = false) => (content
    ? h('div', {}, h('div', { class: 'label' }, label), pre ? h('pre', {}, content) : h('div', { class: 'text' }, content)) : null);
  const ev = f.evidence && Object.keys(f.evidence).length ? JSON.stringify(f.evidence, null, 2) : '';
  return h('tr', { class: 'detail' }, h('td', { colspan: 5 }, h('div', { class: 'detail-grid' },
    block('Description', f.description),
    block('Location', f.file_path ? `${f.file_path}${f.line_number ? `:${f.line_number}` : ''}` : ''),
    block('Code', f.code_snippet, true),
    block('LLM triage', f.ai_explanation),
    block('Why it needs review', f.review_reason),
    block('MITRE ATT&CK', (f.mitre_ids || []).join(', ')),
    block('Evidence', ev, true))));
}

function renderReview(r) {
  const ran = (r.modules_ran || []).includes('ai_review');
  const flagged = r.findings.filter((f) => f.module === 'ai_review' && f.finding_id !== 'AI-REVIEW-PARTIAL');
  const partial = r.findings.find((f) => f.finding_id === 'AI-REVIEW-PARTIAL');
  const badge = $('tab-review-count');
  badge.textContent = ran ? String(flagged.length) : '';
  badge.className = `badge${flagged.length ? ' red' : ran ? ' green' : ''}`;

  const out = [];
  if (!ran) {
    out.push(h('p', { class: 'muted' }, 'Source review did not run for this scan. Enable “LLM review of every source file” in the scan options (packages, repositories and folders).'));
  } else if (!flagged.length) {
    out.push(h('div', { class: 'alert ok' }, '✓ The LLM read the source files and flagged none of them.'));
  }
  for (const f of flagged) {
    const ev = f.evidence || {};
    const verdict = String(ev.verdict || (f.finding_id.includes('MALICIOUS') ? 'malicious' : 'suspicious'));
    const file = String(f.title || '').replace(/^AI review: \w+ behaviou?r in /, '') || basename(f.file_path);
    const behaviors = Array.isArray(ev.behaviors) ? ev.behaviors : [];
    out.push(h('div', { class: 'review-item' },
      h('div', { class: 'review-head' },
        h('span', { class: `pill ${verdict === 'malicious' ? 'sev-high' : 'sev-medium'}` }, verdict),
        h('span', { class: 'review-file' }, file),
        ev.ai_confidence != null ? h('span', { class: 'tag' }, `model confidence ${Math.round(ev.ai_confidence * 100)}%`) : null),
      h('p', { class: 'review-summary' }, String(f.description || '').split(' Behaviours: ')[0]),
      behaviors.length ? h('table', { class: 'table' },
        h('thead', {}, h('tr', {}, h('th', {}, 'Line'), h('th', {}, 'Category'), h('th', {}, 'What the code does'))),
        h('tbody', {}, behaviors.map((b) => h('tr', {},
          h('td', { class: 'line' }, b.line ? String(b.line) : '–'),
          h('td', { class: 'cat' }, String(b.category || 'other')),
          h('td', {}, String(b.description || '')))))) : null));
  }
  if (partial) out.push(h('div', { class: 'alert warn' }, partial.description));
  if (flagged.length) out.push(h('p', { class: 'note' }, 'LLM verdicts are leads for a human reviewer. Their weight in the score is capped; a “malicious” verdict raises the score to at least Hold.'));
  fill($('review'), out);
}

function scoreRow(line) {
    const text = line.replace(/^[•⚠🔥\s]+/u, '');
    const m = text.match(/^(.*?)\s*(?:→|->)\s*(.+)$/);
    const numeric = m && /^[+\-−]?[\d.]+\s*(?:pts?)?$|^\d+\/100$/.test(m[2].trim());
    const label = m && !numeric ? `${m[1]}: ${m[2]}` : (m ? m[1] : text);
    const value = numeric ? m[2] : '';
    let cls = '';
    if (/^Total Score/i.test(text)) cls = 'total';
    else if (/Correlation/i.test(text)) cls = 'corr';
    else if (/Floor/i.test(text)) cls = 'floor';
    else if (/^(Score Breakdown|Informational|Normalization)/i.test(text)) cls = 'dim';
    const total = cls === 'total' ? text.match(/^Total Score:?\s*(.*)$/i) : null;
    return h('tr', { class: cls }, h('td', {}, total ? 'Total score (before floors)' : label), h('td', { class: 'pts' }, total ? total[1] : value));
}

function renderScore(r) {
  const lines = (r.pri_breakdown || []).map(stripMarkup).filter(Boolean);
  // The breakdown holds the risk score, then a separate "Code Weakness Score" section.
  const split = lines.findIndex((l) => /^Code Weakness Score/i.test(l));
  const riskLines = split >= 0 ? lines.slice(0, split) : lines;
  const weakLines = split >= 0 ? lines.slice(split + 1) : [];
  const rows = riskLines.map(scoreRow);
  const final = Math.round(Number(r.pri_score ?? 0));
  rows.push(h('tr', { class: 'total' }, h('td', {}, 'Final risk score'), h('td', { class: 'pts' }, `${final}/100`)));
  if (split >= 0) {
    const ws = Math.round(Number(r.weakness_score ?? 0));
    rows.push(h('tr', { class: 'section' },
      h('td', {}, 'Code weakness score — SAST/CVE/misconfiguration, reported separately'),
      h('td', { class: 'pts' }, `${ws}/100 · ${r.weakness_level || ''}`)));
    rows.push(...weakLines.map(scoreRow));
  }
  fill($('score-table').tBodies[0], rows);
}

const WEAKNESS_TAG = { none: 'ok', low: 'ok', moderate: 'warn', high: 'bad', severe: 'bad' };

function downloadReport() {
  const blob = new Blob([JSON.stringify(state.report, null, 2)], { type: 'application/json' });
  const a = h('a', { href: URL.createObjectURL(blob), download: `suscheck-${(basename(state.report.target) || 'report').replace(/[^\w.-]+/g, '_')}.json` });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
}

// ── Wiring ─────────────────────────────────────────────────────────────────
function init() {
  loadPrefs();
  syncDependentToggles();
  const themeBtn = $('theme-btn');
  const showTheme = () => { themeBtn.textContent = window.susTheme.LABELS[window.susTheme.current()]; };
  showTheme();
  themeBtn.addEventListener('click', () => { window.susTheme.cycle(); showTheme(); });
  setMode('path');

  for (const tab of document.querySelectorAll('#mode-tabs .tab')) tab.addEventListener('click', () => setMode(tab.dataset.mode));
  $('scan-form').addEventListener('submit', (e) => { e.preventDefault(); runScan().catch(console.error); });
  $('flag-ai').addEventListener('change', syncDependentToggles);
  $('flag-vt').addEventListener('change', syncDependentToggles);
  $('flag-upload_vt').addEventListener('change', (e) => {
    if (e.target.checked && !window.confirm('Files VirusTotal has never seen will be uploaded and become available to VirusTotal users. Continue?')) {
      e.target.checked = false;
    }
  });
  for (const id of ['profile', 'timeout', ...FLAG_IDS.map((f) => `flag-${f}`)]) $(id).addEventListener('change', savePrefs);

  $('upload-input').addEventListener('change', (e) => { const f = e.target.files?.[0]; e.target.value = ''; scanFile(f).catch(console.error); });
  const dz = $('dropzone');
  dz.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('over'); });
  dz.addEventListener('dragleave', () => dz.classList.remove('over'));
  dz.addEventListener('drop', (e) => { e.preventDefault(); dz.classList.remove('over'); if (!state.busy) scanFile(e.dataTransfer.files?.[0]).catch(console.error); });

  $('report-input').addEventListener('change', async (e) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      const data = JSON.parse(await file.text());
      if (!data || !Array.isArray(data.findings)) throw new Error('not a report');
      setReport(data, 'local');
      if (location.hash === '#report=local') showReport(); else location.hash = 'report=local';
    } catch {
      showError(`${file.name} is not a SusCheck JSON report.`);
    }
  });

  for (const t of document.querySelectorAll('#report-tabs .rtab')) t.addEventListener('click', () => selectTab(t.dataset.tab));
  $('search').addEventListener('input', () => { state.page = 1; renderFindings(); });
  for (const id of ['sev-filter', 'module-filter', 'hide-fp']) $(id).addEventListener('change', () => { state.page = 1; renderFindings(); });
  $('more-btn').addEventListener('click', () => { state.page += 1; renderFindings(); });
  $('download-btn').addEventListener('click', downloadReport);
  $('rescan-btn').addEventListener('click', () => {
    const target = state.report?.target || '';
    setMode('path');
    $('target').value = target;
    location.hash = '';
    runScan(null, target).catch(console.error);
  });

  window.addEventListener('hashchange', () => { selectTab('detection'); route().catch(console.error); });
  loadStatus().catch(console.error);

  // Started with --report: open it directly; otherwise start on the scan page.
  if (!location.hash) {
    fetchJson('/healthz').then(({ body }) => {
      // Open the --report file once per browser session; afterwards "#" (home) must stay home.
      let seen = false;
      try { seen = sessionStorage.getItem('suscheck.openedLatest') === '1'; sessionStorage.setItem('suscheck.openedLatest', '1'); } catch { /* ignore */ }
      if (body?.report_exists && !seen && !location.hash) location.hash = 'report=latest';
      else route().catch(console.error);
    }).catch(() => route().catch(console.error));
  } else {
    route().catch(console.error);
  }
}

document.addEventListener('DOMContentLoaded', init);
