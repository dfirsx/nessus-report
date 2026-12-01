const $ = (s) => document.querySelector(s);
function on(sel, type, fn) { const el = $(sel); if (el) el.addEventListener(type, fn); }
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const SEV = ['Info','Low','Medium','High','Critical'];
const SEV_COLOR = {Critical:'#dc2626', High:'#ea580c', Medium:'#ca8a04', Low:'#16a34a', Info:'#0284c7'};

/* Plugin inventarisasi/informatif yang defaultnya tidak dicentang pada
   halaman ringkasan. Temuan lain tetap dicentang secara default. */
const DEFAULT_UNCHECKED = new Set([
  '10107','10287','10863','10919','11219','11935','11936','12053','19506',
  '136318','156899','209654','21643','22964','24260','277650','277654',
  '298387','35297','45590','46180','46215','54615','56984','57041',
  '84821','91263','94761'
]);

/* Samakan dengan _compress_ips() di app/summary.py supaya target hasil
   daftar target pada kartu ruang lingkup tetap ringkas (rentang, bukan ribuan IP). */
function ipv4ToInt(value) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(value).trim());
  if (!m) return null;
  const p = m.slice(1).map(Number);
  if (p.some(n => n > 255)) return null;
  return ((p[0] * 256 + p[1]) * 256 + p[2]) * 256 + p[3];
}
function compressIPs(items) {
  const ips = [], others = [];
  for (const item of items || []) {
    const n = ipv4ToInt(item);
    if (n === null) others.push(String(item));
    else ips.push([n, String(item).trim()]);
  }
  ips.sort((a, b) => a[0] - b[0]);
  const out = [...others];
  let i = 0;
  while (i < ips.length) {
    let [startVal, startTxt] = ips[i];
    let [endVal, endTxt] = ips[i];
    let j = i + 1;
    while (j < ips.length && ips[j][0] === endVal + 1) {
      [endVal, endTxt] = ips[j];
      j++;
    }
    out.push(endVal > startVal ? `${startTxt}-${endTxt}` : startTxt);
    i = j;
  }
  return out;
}

/* ---------------- helpers (v2) ---------------- */
function refreshSelection(container, badge, set) {
  document.querySelectorAll(`${container} input[data-pick]`).forEach(x => {
    x.checked = set.has(Number(x.value));
    x.closest('.item')?.classList.toggle('selected', x.checked);
  });
  $(badge).textContent = `${set.size} dipilih`;
}
function renderChips(sel, set, cache, key, labelFn) {
  const el = $(sel);
  if (!set.size) { el.innerHTML = '<span class="muted small">Belum ada yang dipilih.</span>'; return; }
  el.innerHTML = [...set].map(id => {
    const row = (cache || []).find(x => x[key] === id);
    return `<span class="chip">${esc(row ? labelFn(row) : '#' + id)}</span>`;
  }).join('');
}

function syncActions(prefix, count) {
  ['Summary', 'Report', 'Save'].forEach(k => {
    const el = $(`#${prefix}${k}`);
    if (el) el.disabled = count === 0;
  });
}

async function withBusy(btn, text, fn) {
  if (!btn || btn.disabled) return;
  const html = btn.innerHTML;
  btn.disabled = true; btn.classList.add('busy'); btn.textContent = text;
  try { return await fn(); }
  finally { btn.disabled = false; btn.classList.remove('busy'); btn.innerHTML = html; }
}

function renderSummaryHTML(d) {
  const name = d.report_name || (d.scan && d.scan.name) || 'Laporan Nessus';
  const sev = d.severity_counts || {};
  const hosts = d.severity_hosts || {};
  const totals = d.totals || {};
  const order = ['Critical', 'High', 'Medium', 'Low', 'Info'];
  const max = Math.max(1, ...order.map(k => Number(sev[k] || 0)));
  const bars = order.map(k => `
    <div class="sev-row">
      <span class="sev-name">${k}</span>
      <div class="sev-track"><div class="sev-fill" style="width:${Math.round((sev[k] || 0) / max * 100)}%;background:${SEV_COLOR[k]}"></div></div>
      <span class="sev-num">${sev[k] || 0}</span>
      <span class="sev-host">${hosts[k] || 0} host</span>
    </div>`).join('');
  const topRows = (d.top_findings || []).map(f => `
    <tr><td>${esc(f.plugin_name)}</td>
    <td><span class="sev s-${esc(f.severity)}">${esc(f.severity)}</span></td>
    <td>${f.host_count}</td><td>${esc(f.finding_name_en || '-')}</td></tr>`).join('');
  const sources = (d.sources || []).map(s =>
    `<li>${esc(s.name || s.scan_id || s.upload_id || '-')} — ${s.findings ?? '?'} finding, ${s.host_count ?? '?'} host</li>`).join('');
  return `
    <div class="card-head">
      <div><h2>${esc(name)}</h2>
        <div class="muted small">${esc(d.generated_at || '')} · ${esc(d.source || '')}</div></div>
      <button class="btn sm" data-raw-toggle type="button">Data mentah</button>
    </div>
    <p class="lead">${esc(d.executive_summary || '')}</p>
    <div class="stat-row">
      <div class="stat"><span>Total finding</span><b>${totals.findings || 0}</b></div>
      <div class="stat"><span>Dipetakan</span><b>${totals.matched || 0}</b></div>
      <div class="stat"><span>Match rate</span><b>${totals.match_rate || 0}%</b></div>
      <div class="stat"><span>Host</span><b>${(d.scan && d.scan.host_count) || 0}</b></div>
    </div>
    <h3>Severity</h3>
    <div class="sev-list">${bars}</div>
    <h3>Temuan prioritas</h3>
    <table class="rtable"><thead><tr><th>Nama plugin</th><th>Severity</th><th>Host unik</th><th>Temuan rulebook</th></tr></thead>
      <tbody>${topRows || '<tr><td colspan="4">Tidak ada finding.</td></tr>'}</tbody></table>
    ${sources ? `<h3>Sumber</h3><ul class="src">${sources}</ul>` : ''}
    <pre class="code raw hide">${esc(JSON.stringify(d, null, 2))}</pre>`;
}

const SEV_ORDER = ['Critical', 'High', 'Medium', 'Low', 'Info'];
let reportDrafts = {};

function ipToNum(ip) {
  const p = String(ip || '').split('.').map(Number);
  if (p.length !== 4 || p.some(x => !Number.isInteger(x) || x < 0 || x > 255)) return null;
  return ((p[0] * 256 + p[1]) * 256 + p[2]) * 256 + p[3];
}
function numToIp(n) {
  return [ (n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255 ].join('.');
}
function compressIPs(items) {
  const nums = [], others = [];
  (items || []).forEach(x => {
    const n = ipToNum(x);
    if (n === null) others.push(String(x)); else nums.push([n, String(x)]);
  });
  nums.sort((a, b) => a[0] - b[0]);
  const out = [...others];
  let i = 0;
  while (i < nums.length) {
    const start = nums[i][0]; let end = start; let j = i + 1;
    while (j < nums.length && nums[j][0] === end + 1) { end = nums[j][0]; j++; }
    out.push(end > start ? numToIp(start) + '-' + numToIp(end) : numToIp(start));
    i = j;
  }
  return out;
}

function renderSplitHTML(d) {
  const scope = d.infra.scan || {};
  const targetRanges = compressIPs(d.target_hosts || d.scope_hosts || []);
  const targetHtml = targetRanges.length
    ? `<div class="ip-grid3">${targetRanges.slice(0, 300).map(x => `<span class="ip-cell mono">${esc(x)}</span>`).join('')}</div>`
      + (targetRanges.length > 300 ? `<div class="small muted">Menampilkan 300 rentang pertama dari ${targetRanges.length}.</div>` : '')
    : esc(scope.targets || '-');
  const hostCells = [...new Set((d.scope_hosts || []).map(x => String(x).trim()).filter(Boolean))];
  const hostHtml = hostCells.length
    ? `<div class="ip-grid3">${hostCells.slice(0, 500).map(x => `<span class="ip-cell mono">${esc(x)}</span>`).join('')}</div>`
      + (hostCells.length > 500 ? `<div class="small muted">Menampilkan 500 IP pertama dari ${hostCells.length}.</div>` : '')
    : esc(scope.targets || '-');

  const scopeCard = `<div class="card report-section"><div class="card-head"><h2>1. Ruang Lingkup</h2></div>
    <table class="scope-table"><tbody>
      <tr><th>Nama laporan</th><td>${esc(d.report_name || '-')}</td></tr>
      <tr><th>Target</th><td>${targetHtml}</td></tr>
      <tr><th>Jumlah host</th><td><b>${scope.host_count || 0}</b>${hostHtml}</td></tr>
      <tr><th>Waktu scan</th><td>${esc(String(scope.scanned_at || '-'))}</td></tr>
    </tbody></table></div>`;

  const pieCard = (s, title, cat) => {
    const counts = s.severity_counts || {};
    const total = SEV_ORDER.reduce((a, k) => a + (counts[k] || 0), 0);
    const stops = [], legend = [];
    let start = 0;
    SEV_ORDER.forEach(k => {
      const n = counts[k] || 0;
      if (!n || !total) return;
      const pct = n / total * 100;
      stops.push(`${SEV_COLOR[k]} ${start.toFixed(2)}% ${(start + pct).toFixed(2)}%`);
      start += pct;
      legend.push(`<div class="pie-lg"><i style="background:${SEV_COLOR[k]}"></i><span>${k}</span><b>${n}</b></div>`);
    });
    const gradient = stops.length ? `conic-gradient(${stops.join(',')})` : '#e2e8f0';
    return `<div class="pie-card team-${cat}"><h4>${esc(title)} <span class="muted small">${total} finding</span></h4>
      <div class="pie-row">
        <div class="pie" style="background:${gradient}"><div class="pie-hole"><b>${total}</b><small>finding</small></div></div>
        <div class="pie-legend">${legend.join('') || '<span class="muted small">Tidak ada finding</span>'}</div>
      </div></div>`;
  };

  const detailSection = (s, number, label, cat) => {
    const check = (f) => `<input type="checkbox" class="draft-check" data-key="${cat}::${esc(f.plugin_id)}"${DEFAULT_UNCHECKED.has(String(f.plugin_id)) ? '' : ' checked'}>`;
    const all = (s.top_findings || []).concat(s.other_findings || []);
    const rows = all.map((f, i) => `<tr><td>${check(f)}</td><td>${i + 1}</td><td>${esc(f.plugin_name)}</td>
      <td><span class="sev s-${esc(f.severity)}">${esc(f.severity)}</span></td><td>${f.host_count}</td>
      <td>${esc(f.finding_name_en || '-')}</td></tr>`).join('')
      || '<tr><td colspan="6">Tidak ada finding.</td></tr>';
    return `<div class="subbab ${cat}"><h3>${number} ${label}</h3>
      <p class="lead">${esc(s.executive_summary || '')}</p>
      <p class="muted small">${(s.totals || {}).findings || 0} finding · ${(s.totals || {}).matched || 0} dipetakan (${(s.totals || {}).match_rate || 0}%)</p>
      <table class="rtable"><thead><tr><th><input type="checkbox" class="draft-check-all" data-cat="${cat}" checked title="Centang/hapus semua di bagian ini"></th><th>No</th><th>Nama plugin</th><th>Severity</th><th>Host unik</th><th>Temuan rulebook</th></tr></thead><tbody>${rows}</tbody></table>
    </div>`;
  };

  return `<div class="report-section">
    <div class="toolbar inner draft-bar">
      <button class="btn sm primary" data-draft-apply type="button">Terapkan pilihan</button>
      <button class="btn sm danger" data-draft-remove-info type="button">Hapus temuan Info</button>
      <span class="muted small">Centang temuan yang dipertahankan — yang tidak dicentang dibuang saat diterapkan.</span>
    </div>
    ${scopeCard}
    <div class="card report-section"><div class="card-head"><h2>2. Ringkasan Temuan</h2></div>
      <div class="sum-grid">
        ${pieCard(d.infra, '2.1 Infrastruktur', 'infra')}
        ${pieCard(d.web, '2.2 Web Application', 'web')}
      </div></div>
    <div class="card report-section"><div class="card-head"><h2>3. Detail Temuan</h2></div>
      ${detailSection(d.infra, '3.1', 'Infrastruktur', 'infra')}
      ${detailSection(d.web, '3.2', 'Web Application', 'web')}
    </div>
    <pre class="code raw hide">${esc(JSON.stringify(d, null, 2))}</pre>
  </div>`;
}

function showResult(sel, d) {
  const el = $(sel);
  el.innerHTML = (d && d.infra && d.web) ? renderSplitHTML(d) : renderSummaryHTML(d);
  if (d && d.infra && d.web) {
    const findings = [];
    ['infra', 'web'].forEach(cat => {
      const s = d[cat] || {};
      (s.top_findings || []).concat(s.other_findings || []).forEach(f => {
        findings.push({...f, category: f.category || cat,
                       _key: cat + '::' + f.plugin_id, included: true});
      });
    });
    reportDrafts[sel] = {
      edited: (reportDrafts[sel] || {}).edited || false,
      summary: d,
      meta: {
        name: d.report_name || '',
        targets: (d.infra.scan || {}).targets || '',
        host_count: (d.infra.scan || {}).host_count || 0,
        policy: (d.infra.scan || {}).policy || '',
        scanned_at: (d.infra.scan || {}).scanned_at || '',
        host_names: (d.infra.scan || {}).host_names || []
      },
      findings
    };
  } else {
    delete reportDrafts[sel];
  }
  el.classList.remove('hide');
}

document.addEventListener('click', ev => {
  const btn = ev.target.closest('[data-raw-toggle]');
  if (!btn) return;
  const raw = btn.closest('.result-card').querySelector('.raw');
  const hidden = raw.classList.toggle('hide');
  btn.textContent = hidden ? 'Data mentah' : 'Sembunyikan JSON';
});

function collectDraft(sel) {
  const draft = reportDrafts[sel];
  if (!draft) return null;
  const root = $(sel);
  const boxes = root.querySelectorAll('.draft-check');
  if (!boxes.length) return null;
  const keys = new Set([...boxes].filter(b => b.checked).map(b => b.dataset.key));
  return {...draft, findings: draft.findings.filter(f => keys.has(f._key))};
}

async function applyDraft(sel) {
  const draft = reportDrafts[sel];
  if (!draft) return;
  const root = $(sel);
  const keys = new Set([...root.querySelectorAll('.draft-check:checked')].map(x => x.dataset.key));
  draft.findings = draft.findings.filter(f => keys.has(f._key));
  draft.edited = true;
  try {
    const d = await api('/api/reports/preview', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({name: draft.meta.name, meta: draft.meta, findings: draft.findings})
    });
    showResult(sel, d);
    toast(`Ringkasan diperbarui: ${draft.findings.length} temuan.`);
  } catch (e) { toast(e.message, true); }
}

document.addEventListener('click', async ev => {
  const root = ev.target.closest('.result-card');
  const sel = root ? '#' + root.id : null;
  const draft = sel ? reportDrafts[sel] : null;
  if (!draft) return;
  if (ev.target.matches('.draft-check-all')) {
    const table = ev.target.closest('table');
    table.querySelectorAll('.draft-check').forEach(c => { c.checked = ev.target.checked; });
    return;
  }
  if (ev.target.closest('[data-draft-remove-info]')) {
    const before = draft.findings.length;
    draft.findings = draft.findings.filter(f => String(f.severity || '').toLowerCase() !== 'info');
    const removed = before - draft.findings.length;
    if (!removed) return toast('Tidak ada temuan Info untuk dihapus.');
    draft.edited = true;
    try {
      const d = await api('/api/reports/preview', jsonOpts('POST',
        {name: draft.meta.name, meta: draft.meta, findings: draft.findings}));
      showResult(sel, d);
      toast(`${removed} temuan Info dihapus.`);
    } catch (e) { toast(e.message, true); }
    return;
  }
  if (ev.target.closest('[data-draft-apply]')) { await applyDraft(sel); }
});

document.addEventListener('change', ev => {
  if (!ev.target.matches('.draft-check')) return;
  const table = ev.target.closest('table');
  const header = table && table.querySelector('.draft-check-all');
  if (!header) return;
  const boxes = [...table.querySelectorAll('.draft-check')];
  header.checked = boxes.length > 0 && boxes.every(b => b.checked);
});

function openPostReport(action, payload) {
  const count = (payload.ids || payload.findings || []).length;
  if (!count) return toast('Centang minimal satu scan/upload.', true);
  const form = document.createElement('form');
  form.method = 'POST'; form.action = action; form.target = '_blank';
  const input = document.createElement('input');
  input.type = 'hidden'; input.name = 'payload'; input.value = JSON.stringify(payload);
  form.appendChild(input);
  document.body.appendChild(form);
  form.submit();
  form.remove();
}

async function api(path, opts) {
  const r = await fetch(path, opts);
  let d;
  try { d = await r.json(); } catch { d = {}; }
  if (!r.ok) throw new Error(d.detail || d.error || `HTTP ${r.status}`);
  return d;
}
let toastTimer;
function toast(msg, error = false) {
  const el = $('#toast');
  el.textContent = msg;
  el.className = 'toast show' + (error ? ' error' : '');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.className = 'toast', 3500);
}

/* ---------------- navigasi langkah kerja ---------------- */
let activeSource = 'live';
let summaryContext = null;

function goStep(name, sub) {
  document.querySelectorAll('.nav-item').forEach(x => {
    const active = x.dataset.step === name && (x.dataset.sub ? x.dataset.sub === sub : true);
    x.classList.toggle('active', active);
  });
  document.querySelectorAll('.step').forEach(s => s.classList.toggle('hide', s.id !== 'step-' + name));
  if (name === 'admin' && sub) activateSub(sub);
  window.scrollTo({top: 0, behavior: 'smooth'});
}
document.querySelectorAll('.nav-item').forEach(b => b.addEventListener('click', () => {
  goStep(b.dataset.step, b.dataset.sub);
}));
const ADMIN_TITLES = {
  connections: 'Koneksi Nessus', categories: 'Klasifikasi Temuan', findings: 'Rulebook Temuan',
  rules: 'Aturan Plugin', users: 'Pengguna', overview: 'Backup & Status'
};
document.querySelectorAll('.inner-tab[data-cat-tab]').forEach(b => b.addEventListener('click', () => {
  document.querySelectorAll('.inner-tab[data-cat-tab]').forEach(x => x.classList.toggle('active', x === b));
  const tab = b.dataset.catTab;
  document.querySelectorAll('#step-admin .subview').forEach(v => {
    v.classList.toggle('hide', v.id !== 'sub-' + tab);
  });
  if (tab === 'plugin-categories') { loadPluginCategories(); loadPluginCandidates(); }
}));
document.querySelectorAll('.subtab').forEach(b => b.addEventListener('click', () => {
  document.querySelectorAll('.subtab').forEach(x => x.classList.toggle('active', x === b));
  document.querySelectorAll('.subview').forEach(v => v.classList.toggle('hide', v.id !== 'sub-' + b.dataset.sub));
  const title = $('#adminTitle');
  if (title) title.textContent = ADMIN_TITLES[b.dataset.sub] || 'Pengaturan';
}));
function activateSub(name) {
  const b = document.querySelector(`.subtab[data-sub="${name}"]`);
  if (b) b.click();
}
async function loadHealth() {
  try {
    const h = await api('/api/health');
    const rb = h.rulebook || {};
    $('#health').textContent = `Rulebook: ${rb.findings || 0} finding / ${rb.rules || 0} rule · Server: ${h.servers} · Upload: ${h.uploads}`;
  } catch (e) { $('#health').textContent = 'Status tidak tersedia: ' + e.message; }
}

/* ---------------- connections ---------------- */
async function loadServers() {
  try {
    const d = await api('/api/servers');
    const box = $('#connList');
    if (!d.servers.length) { box.innerHTML = '<div class="empty">Belum ada koneksi Nessus.</div>'; }
    else box.innerHTML = d.servers.map(s => `<div class="item"><div>
        <div class="title">${esc(s.name)}</div>
        <div class="sub">${esc(s.base_url)} · ${esc(s.username)} · ${s.last_error ? '⚠ ' + esc(s.last_error) : (s.last_ok_at ? 'OK ' + esc(s.last_ok_at) : 'belum dites')}</div>
      </div><div class="actions"><button class="btn sm" data-test="${s.id}">Test</button>
      <button class="btn sm danger" data-del="${s.id}">Hapus</button></div></div>`).join('');
    await loadServerChoices(d.servers);
  } catch (e) { toast(e.message, true); }
}
async function loadServerChoices(servers) {
  const sel = $('#liveServer');
  const keep = sel.value;
  sel.innerHTML = servers.length
    ? servers.map(s => `<option value="${s.id}">${esc(s.name)} — ${esc(s.base_url)}</option>`).join('')
    : '<option value="">Belum ada server</option>';
  if (keep && servers.some(s => String(s.id) === keep)) sel.value = keep;
}
on('#connForm', 'submit', async (ev) => {
  ev.preventDefault();
  const btn = ev.target.querySelector('button');
  btn.disabled = true;
  try {
    await api('/api/servers', {method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({name:$('#cName').value, base_url:$('#cUrl').value, username:$('#cUser').value, password:$('#cPass').value})});
    ev.target.reset(); toast('Koneksi Nessus tersimpan.'); await loadServers();
  } catch (e) { toast(e.message, true); } finally { btn.disabled = false; }
});
on('#connRefresh', 'click', loadServers);
on('#connList', 'click', async (ev) => {
  const t = ev.target.dataset.test, d = ev.target.dataset.del;
  if (t) {
    toast('Menghubungi Nessus…');
    try { const r = await api(`/api/servers/${t}/test`, {method:'POST'}); toast(`OK · ${r.version || 'Nessus'}`); await loadServers(); }
    catch (e) { toast(e.message, true); await loadServers(); }
  }
  if (d && confirm('Hapus koneksi ini?')) {
    try { await api(`/api/servers/${d}`, {method:'DELETE'}); toast('Koneksi dihapus.'); await loadServers(); }
    catch (e) { toast(e.message, true); }
  }
});

/* ---------------- live scans ---------------- */
let liveScan = null;
let liveSelected = new Set();
let liveScansCache = [];

function refreshSelectionBar() {
  const set = activeSource === 'live' ? liveSelected : uploadSelected;
  const cache = activeSource === 'live' ? liveScansCache : uploadRowsCache;
  $('#selCount').textContent = `${set.size} dipilih`;
  $('#selChips').innerHTML = set.size ? [...set].map(id => {
    const row = cache.find(x => (activeSource === 'live' ? x.scan_id : x.id) === id);
    return `<span class="chip">${esc(row ? (row.name || row.filename || '#' + id) : '#' + id)}</span>`;
  }).join('') : '<span class="muted small">Belum ada yang dipilih.</span>';
}
function refreshLive() {
  document.querySelectorAll('#liveScans input[data-pick]').forEach(x => {
    x.checked = liveSelected.has(Number(x.value));
    x.closest('.item')?.classList.toggle('selected', x.checked);
  });
  document.querySelectorAll('#liveScans .item').forEach(x =>
    x.classList.toggle('active', Number(x.dataset.scan) === liveScan));
  if (activeSource === 'live') refreshSelectionBar();
}
function liveIds() { return [...liveSelected]; }

on('#liveServer', 'change', () => {
  liveScan = null; liveSelected.clear(); liveScansCache = [];
  refreshLive();
  $('#liveFindings').innerHTML = '<div class="empty">Pilih server dulu, lalu klik <b>Muat scan</b>.</div>';
});
on('#liveLoad', 'click', () => withBusy($('#liveLoad'), 'Memuat…', async () => {
  const id = $('#liveServer').value;
  if (!id) return toast('Tambahkan koneksi Nessus dulu.', true);
  $('#liveScans').innerHTML = '<div class="empty">Memuat scan…</div>';
  try {
    const d = await api(`/api/servers/${id}/scans`);
    liveScansCache = d.scans;
    $('#liveInfo').textContent = `${d.total} scan`;
    $('#liveScans').innerHTML = d.scans.length ? d.scans.map(s =>
      `<div class="item" data-scan="${s.scan_id}">
        <input type="checkbox" data-pick value="${s.scan_id}" ${liveSelected.has(s.scan_id) ? 'checked' : ''}>
        <div class="pick-body"><div class="title">${esc(s.name)}</div>
          <div class="sub">${esc(s.status)} · ${esc(s.targets || '')} · ${esc(s.folder || '')}</div></div></div>`).join('')
      : '<div class="empty">Tidak ada scan.</div>';
    refreshLive();
  } catch (e) { $('#liveScans').innerHTML = `<div class="empty">${esc(e.message)}</div>`; toast(e.message, true); }
}));
on('#liveScans', 'change', (ev) => {
  if (!ev.target.matches('input[data-pick]')) return;
  const sid = Number(ev.target.value);
  if (ev.target.checked) liveSelected.add(sid); else liveSelected.delete(sid);
  refreshLive();
});
on('#liveScans', 'click', async (ev) => {
  if (ev.target.matches('input[data-pick]')) return;
  const item = ev.target.closest('[data-scan]');
  if (!item) return;
  const sid = Number(item.dataset.scan);
  liveScan = sid;
  liveSelected = new Set([sid]); // klik baris = pilih satu; centang untuk multi
  refreshLive();
  $('#liveFindings').innerHTML = '<div class="empty">Mengambil finding…</div>';
  try {
    const d = await api(`/api/servers/${$('#liveServer').value}/scans/${sid}/findings`);
    $('#liveCount').textContent = `${d.findings.length} finding · ${d.matched} dipetakan · ${d.scan.host_count} host`;
    $('#liveFindings').innerHTML = d.findings.length ? d.findings.slice(0, 200).map(f => findingRow(f)).join('')
      : '<div class="empty">Tidak ada finding.</div>';
  } catch (e) { toast(e.message, true); }
});
on('#liveSelectAll', 'click', () => {
  if (!liveScansCache.length) return toast('Muat scan dulu.', true);
  liveSelected = new Set(liveScansCache.map(s => s.scan_id));
  refreshLive();
});
on('#liveClear', 'click', () => { liveSelected.clear(); liveScan = null; refreshLive(); });
on('#liveDiagnose', 'click', async () => {
  const id = $('#liveServer').value;
  if (!id) return toast('Pilih server dulu.', true);
  try {
    const d = await api(`/api/servers/${id}/diagnose`);
    toast(`API baca: ${d.read ? 'ya' : 'tidak'} · API tulis: ${d.write_scan ? 'ya' : 'tidak'}${d.detail ? ' — ' + d.detail : ''}`);
  } catch (e) { toast(e.message, true); }
});
on('#liveSummary', 'click', () => withBusy($('#liveSummary'), 'Mengambil…', async () => {
  const ids = liveIds();
  if (!ids.length) return toast('Centang minimal satu scan.', true);
  try {
    const d = await api(`/api/servers/${$('#liveServer').value}/scans/summary`, {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({scan_ids: ids, report_name: $('#liveReportName').value})
    });
    showResult('#liveResult', d);
    toast(`Ringkasan ${ids.length} scan siap.`);
  } catch (e) { toast(e.message, true); }
}));
on('#liveReport', 'click', () => {
  const draft = collectDraft('#liveResult');
  const name = $('#liveReportName').value.trim();
  if (draft) {
    openPostReport('/api/reports/html-form', {name, meta: {...draft.meta, name}, findings: draft.findings});
    return;
  }
  const ids = liveIds();
  if (ids.length) openPostReport(`/api/servers/${$('#liveServer').value}/scans/report`,
    {ids, name});
});
function findingRow(f) {
  const sev = SEV[f.severity] || 'Info';
  const cat = f.category === 'web' ? 'web' : 'infra';
  return `<div class="item"><div><div class="title"><span class="sev s-${sev}">${sev}</span> ${esc(f.plugin_name)}
    <span class="cat-badge c-${cat}">${cat === 'web' ? 'Web' : 'Infra'}</span></div>
    <div class="sub">Plugin ${esc(f.plugin_id)} · ${f.host_count} host ${f.finding_name_en ? '· ' + esc(f.finding_name_en) : ''}</div></div></div>`;
}

/* ---------------- uploads ---------------- */
let uploadId = null;
let uploadSelected = new Set();
let uploadRowsCache = [];

function refreshUpload() {
  document.querySelectorAll('#upList input[data-pick]').forEach(x => {
    x.checked = uploadSelected.has(Number(x.value));
    x.closest('.item')?.classList.toggle('selected', x.checked);
  });
  document.querySelectorAll('#upList .item').forEach(x =>
    x.classList.toggle('active', Number(x.dataset.up) === uploadId));
  if (activeSource === 'upload') refreshSelectionBar();
}
function uploadIds() { return [...uploadSelected]; }

async function loadUploads() {
  try {
    const rows = await api('/api/uploads');
    uploadRowsCache = rows;
    const box = $('#upList');
    if (!rows.length) { box.innerHTML = '<div class="empty">Belum ada upload.</div>'; refreshUpload(); return; }
    box.innerHTML = rows.map(u => `<div class="item" data-up="${u.id}">
      <input type="checkbox" data-pick value="${u.id}" ${uploadSelected.has(u.id) ? 'checked' : ''}>
      <div class="pick-body"><div class="title">${esc(u.name || u.filename)}</div>
        <div class="sub">${u.finding_count} finding · ${u.matched_count} dipetakan · ${u.host_count} host · ${esc(u.created_at)}</div></div>
      <button class="btn sm danger" data-updel="${u.id}">×</button></div>`).join('');
    refreshUpload();
    if (!uploadId && rows[0]) await openUpload(rows[0].id);
  } catch (e) { toast(e.message, true); }
}
async function openUpload(id) {
  uploadId = Number(id);
  refreshUpload();
  $('#upFindings').innerHTML = '<div class="empty">Memuat finding…</div>';
  try {
    const rows = await api(`/api/uploads/${uploadId}/findings?matched=0`);
    $('#upCount').textContent = `${rows.length} finding`;
    $('#upFindings').innerHTML = rows.length ? rows.slice(0, 300).map(findingRow).join('') : '<div class="empty">Tidak ada finding.</div>';
  } catch (e) { toast(e.message, true); }
}
async function uploadFile(file) {
  if (!file) return;
  if (!/\.(nessus|xml)$/i.test(file.name)) return toast('Pilih file .nessus atau .xml.', true);
  const fd = new FormData(); fd.append('file', file);
  toast('Mengunggah dan mem-parsing…');
  try {
    const r = await api('/api/uploads', {method:'POST', body:fd});
    toast(`Selesai: ${r.findings} finding, ${r.matched} dipetakan.`);
    uploadId = r.id; uploadSelected = new Set([r.id]);
    await loadUploads(); await openUpload(r.id);
  } catch (e) { toast(e.message, true); }
}
on('#drop', 'click', () => $('#file').click());
on('#file', 'change', e => uploadFile(e.target.files[0]));
['dragenter','dragover'].forEach(ev => on('#drop', ev, e => { e.preventDefault(); $('#drop').classList.add('over'); }));
['dragleave','drop'].forEach(ev => on('#drop', ev, e => { e.preventDefault(); $('#drop').classList.remove('over'); }));
on('#drop', 'drop', e => uploadFile(e.dataTransfer.files[0]));
on('#upRefresh', 'click', loadUploads);
on('#upList', 'change', (ev) => {
  if (!ev.target.matches('input[data-pick]')) return;
  const id = Number(ev.target.value);
  if (ev.target.checked) uploadSelected.add(id); else uploadSelected.delete(id);
  refreshUpload();
});
on('#upList', 'click', async (ev) => {
  if (ev.target.matches('input[data-pick]')) return;
  const del = ev.target.dataset.updel;
  if (del) {
    ev.stopPropagation();
    if (!confirm('Hapus upload ini?')) return;
    try {
      await api(`/api/uploads/${del}`, {method:'DELETE'});
      if (uploadId === Number(del)) uploadId = null;
      uploadSelected.delete(Number(del));
      toast('Upload dihapus.'); await loadUploads();
    } catch (e) { toast(e.message, true); }
    return;
  }
  const item = ev.target.closest('[data-up]');
  if (item) {
    const id = Number(item.dataset.up);
    uploadSelected = new Set([id]); // klik baris = pilih satu; centang untuk multi
    refreshUpload();
    await openUpload(id);
  }
});
on('#upSelectAll', 'click', () => {
  if (!uploadRowsCache.length) return toast('Belum ada upload.', true);
  uploadSelected = new Set(uploadRowsCache.map(u => u.id));
  refreshUpload();
});
on('#upClear', 'click', () => { uploadSelected.clear(); uploadId = null; refreshUpload(); });
on('#upSummary', 'click', () => withBusy($('#upSummary'), 'Mengambil…', async () => {
  const ids = uploadIds();
  if (!ids.length) return toast('Centang minimal satu upload.', true);
  try {
    const d = await api('/api/uploads/summary', {
      method: 'POST', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({ids, report_name: $('#upReportName').value})
    });
    showResult('#upResult', d);
    toast(`Ringkasan ${ids.length} upload siap.`);
  } catch (e) { toast(e.message, true); }
}));
on('#upReport', 'click', () => {
  const draft = collectDraft('#upResult');
  const name = $('#upReportName').value.trim();
  if (draft) {
    openPostReport('/api/reports/html-form', {name, meta: {...draft.meta, name}, findings: draft.findings});
    return;
  }
  const ids = uploadIds();
  if (ids.length) openPostReport('/api/uploads/report', {ids, name});
});
on('#upDelete', 'click', async () => {
  if (!uploadId || !confirm('Hapus upload ini?')) return;
  try { await api(`/api/uploads/${uploadId}`, {method:'DELETE'}); uploadId = null; $('#upFindings').innerHTML = '<div class="empty">Pilih upload dulu.</div>'; $('#upCount').textContent = ''; toast('Upload dihapus.'); await loadUploads(); }
  catch (e) { toast(e.message, true); }
});

/* ---------------- simpan & riwayat report ---------------- */
async function saveReport(source) {
  const btn = source === 'live' ? $('#liveSave') : $('#upSave');
  await withBusy(btn, 'Menyimpan…', async () => {
    const name = (source === 'live' ? $('#liveReportName') : $('#upReportName')).value.trim();
    if (!name) return toast('Isi Nama report terlebih dahulu.', true);
    const ids = source === 'live' ? liveIds() : uploadIds();
    const draft = collectDraft(source === 'live' ? '#liveResult' : '#upResult');
    const body = {name, source, ids};
    if (draft) {
      body.findings = draft.findings;
      body.meta = {...draft.meta, name};
      if (!draft.findings.length) return toast('Centang minimal satu temuan.', true);
      const ctx = summaryContext || {};
      if (ctx.source === 'live') {
        body.server_id = Number($('#liveServer').value);
        body.scan_ids = ctx.ids;
      }
    } else if (!ids.length) {
      return toast('Centang minimal satu scan/upload.', true);
    }
    if (source === 'live') body.server_id = Number($('#liveServer').value);
    try {
      const r = await api('/api/reports', {
        method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)
      });
      toast(`Report "${r.name}" tersimpan.`);
      await loadReports();
    } catch (e) { toast(e.message, true); }
  });
}
on('#liveSave', 'click', () => saveReport('live'));
on('#upSave', 'click', () => saveReport('upload'));

async function loadReports() {
  try {
    const rows = await api('/api/reports');
    const box = $('#reportList');
    if (!rows.length) { box.innerHTML = '<div class="empty">Belum ada report tersimpan.</div>'; return; }
    box.innerHTML = rows.map(r => `<div class="item" data-report="${r.id}">
      <div class="pick-body">
        <div class="title">${esc(r.name)}</div>
        <div class="sub">${r.source === 'live' ? 'Scan Live' : 'Upload'} · ${r.item_count} item · ${esc(r.created_at)}</div>
      </div>
      <div class="actions">
        <button class="btn sm" data-repsum="${r.id}">Ringkasan</button>
        <a class="btn sm" href="/api/reports/${r.id}/html" target="_blank" rel="noopener">HTML</a>
        <a class="btn sm" href="/api/reports/${r.id}/docx" rel="noopener">DOCX</a>
        <button class="btn sm" data-repren="${r.id}">Rename</button>
        <button class="btn sm" data-repregen="${r.id}">Regenerate</button>
        <button class="btn sm danger" data-repdel="${r.id}">Hapus</button>
      </div></div>`).join('');
  } catch (e) { toast(e.message, true); }
}
on('#reportRefresh', 'click', loadReports);
on('#reportList', 'click', async (ev) => {
  const del = ev.target.dataset.repdel;
  if (del) {
    if (!confirm('Hapus report tersimpan ini?')) return;
    try { await api(`/api/reports/${del}`, {method:'DELETE'}); toast('Report dihapus.'); await loadReports(); }
    catch (e) { toast(e.message, true); }
    return;
  }
  const ren = ev.target.dataset.repren;
  if (ren) {
    const item = ev.target.closest('[data-report]');
    const oldName = item ? item.querySelector('.title').textContent : '';
    const name = prompt('Nama report baru:', oldName);
    if (name === null) return;
    try {
      await api(`/api/reports/${ren}`, jsonOpts('PATCH', {name: name}));
      toast('Nama report diperbarui.');
      await loadReports();
    } catch (e) { toast(e.message, true); }
    return;
  }
  const regen = ev.target.dataset.repregen;
  if (regen) {
    try {
      const d = await api(`/api/reports/${regen}/regenerate`, {method: 'POST'});
      toast(`Report "${d.name}" diregenerasi (${d.findings} finding).`);
      await loadReports();
    } catch (e) { toast(e.message, true); }
    return;
  }
  const sum = ev.target.dataset.repsum;
  if (sum) {
    try {
      const d = await api(`/api/reports/${sum}`);
      showResult('#reportResult', d.summary);
      $('#reportResult').scrollIntoView({behavior: 'smooth', block: 'start'});
    } catch (e) { toast(e.message, true); }
  }
});

/* ---------------- auth & admin (v2) ---------------- */
const FINDING_FIELDS = ['finding_name_en', 'finding_name_id', 'severity', 'cvss_v4_score',
  'cvss_v4_vector', 'description_id', 'impact_id', 'recommendation_id', 'owasp_category', 'references'];
const RULE_FIELDS = ['plugin_name', 'finding_name_en', 'software_name'];
let APP_USER = null;
let editFindingName = null, editRulePlugin = null, editUserId = null;

function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }
const jsonOpts = (method, body) => ({
  method, headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)
});

async function loadMe() {
  try {
    const d = await api('/api/me');
    APP_USER = d.user;
    $('#whoami').textContent = `${APP_USER.username} · ${APP_USER.role}`;
    if (APP_USER.role === 'admin') {
      await loadAdmin();
      const adminHash = /^#admin(?:-(overview|findings|rules|users|categories|plugin-categories))?$/.exec(location.hash);
      if (adminHash) {
        const sub = adminHash[1] === 'plugin-categories' ? 'categories' : (adminHash[1] || 'categories');
        goStep('admin', sub);
        if (adminHash[1] === 'plugin-categories') {
          const tab = document.querySelector('.inner-tab[data-cat-tab="plugin-categories"]');
          if (tab) tab.click();
        }
      }
    } else {
      document.body.classList.add('role-operator');
      if (location.hash.startsWith('#admin')) toast('Hanya admin yang bisa mengatur aturan.', true);
    }
  } catch (e) {
    location.href = '/login';
  }
}
on('#logoutBtn', 'click', async () => {
  await fetch('/api/logout', {method: 'POST'}).catch(() => {});
  location.href = '/login';
});

async function loadAdmin() {
  await Promise.all([loadAdminOverview(), loadFindings(), loadRules(), loadUsers(), loadCategories(), loadPluginCategories(), loadPluginCandidates()]);
}
async function loadAdminOverview() {
  try {
    const d = await api('/api/admin/overview');
    $('#adminStats').textContent = `${d.findings} temuan · ${d.rules} aturan · ${d.users} pengguna · ${d.reports} report · sumber: ${d.source}${d.imported_at ? ' · import ' + d.imported_at : ''}`;
  } catch (e) { toast(e.message, true); }
}
async function loadFindingOptions() {
  try {
    const rows = await api('/api/admin/findings?limit=500');
    $('#admFindingOptions').innerHTML = rows.map(f => `<option value="${esc(f.finding_name_en)}"></option>`).join('');
  } catch (e) { /* diabaikan */ }
}

async function loadFindings() {
  try {
    const q = $('#admFindQ').value.trim();
    const rows = await api('/api/admin/findings?q=' + encodeURIComponent(q));
    $('#admFindList').innerHTML = rows.length ? rows.map(f => `<div class="item admin-row" data-fname="${esc(f.finding_name_en)}">
      <div class="pick-body"><div class="title">${esc(f.finding_name_en)} <span class="muted small">${esc(f.finding_name_id)}</span></div>
        <div class="sub">${esc(f.severity)} · CVSS ${esc(f.cvss_v4_score)} · ${esc(f.recommendation_id || '-')}</div></div>
      <div class="actions"><button class="btn sm" data-fedit>Edit</button><button class="btn sm danger" data-fdel>Hapus</button></div></div>`).join('')
      : '<div class="empty">Tidak ada temuan.</div>';
  } catch (e) { toast(e.message, true); }
}
function openFindingForm(row) {
  editFindingName = row ? row.finding_name_en : null;
  FINDING_FIELDS.forEach(k => { const el = $('#f_' + k); if (el) el.value = row ? (row[k] ?? '') : ''; });
  $('#admFindForm').classList.remove('hide');
}
on('#admFindAdd', 'click', () => openFindingForm(null));
on('#admFindCancel', 'click', () => $('#admFindForm').classList.add('hide'));
on('#admFindQ', 'input', debounce(loadFindings, 250));
on('#admFindSave', 'click', () => withBusy($('#admFindSave'), 'Menyimpan…', async () => {
  const body = {};
  FINDING_FIELDS.forEach(k => body[k] = $('#f_' + k).value);
  body.cvss_v4_score = Number(body.cvss_v4_score || 0);
  try {
    if (editFindingName) await api('/api/admin/findings/' + encodeURIComponent(editFindingName), jsonOpts('PUT', body));
    else await api('/api/admin/findings', jsonOpts('POST', body));
    toast('Temuan rulebook disimpan.');
    $('#admFindForm').classList.add('hide');
    await loadFindings(); await loadAdminOverview(); await loadFindingOptions();
  } catch (e) { toast(e.message, true); }
}));
on('#admFindList', 'click', async (ev) => {
  const item = ev.target.closest('[data-fname]');
  if (!item) return;
  const name = item.dataset.fname;
  if (ev.target.dataset.fedit !== undefined) {
    openFindingForm(await api('/api/admin/findings?q=' + encodeURIComponent(name)).then(r => r.find(x => x.finding_name_en === name)));
    return;
  }
  if (ev.target.dataset.fdel !== undefined) {
    if (!confirm(`Hapus temuan "${name}"? Aturan plugin yang memakainya juga ikut terhapus.`)) return;
    try { await api('/api/admin/findings/' + encodeURIComponent(name), {method:'DELETE'}); toast('Temuan dihapus.'); await loadFindings(); await loadAdminOverview(); }
    catch (e) { toast(e.message, true); }
  }
});

async function loadRules() {
  try {
    const q = $('#admRuleQ').value.trim();
    const [rows, findings] = await Promise.all([
      api('/api/admin/rules?q=' + encodeURIComponent(q)),
      api('/api/admin/findings?limit=500')
    ]);
    const allNames = [...new Set((findings || []).map(f => f.finding_name_en).filter(Boolean))].sort();
    const allPlugins = [...new Set((rows || []).map(r => r.plugin_name).filter(Boolean))].sort();
    $('#admFindingOptions').innerHTML = allNames.map(n => `<option value="${esc(n)}"></option>`).join('');
    $('#admPluginOptions').innerHTML = allPlugins.map(n => `<option value="${esc(n)}"></option>`).join('');
    const used = new Set((rows || []).map(r => r.finding_name_en));
    const unused = allNames.filter(n => !used.has(n));
    $('#admRuleUnused').innerHTML = unused.length ? unused.map(n => `
      <div class="item admin-row"><div class="pick-body"><div class="title">${esc(n)}</div>
        <div class="sub">Belum memiliki aturan plugin</div></div>
        <div class="actions"><button class="btn sm" data-rpick="${esc(n)}">Pilih</button></div></div>`).join('')
      : '<div class="empty">Semua temuan sudah terpetakan.</div>';
    $('#admRuleList').innerHTML = rows.length ? rows.map(r => `<div class="item admin-row" data-rplugin="${esc(r.plugin_name)}">
      <div class="pick-body"><div class="title">${esc(r.plugin_name)}</div>
        <div class="sub">→ ${esc(r.finding_name_en)}${r.software_name ? ' · ' + esc(r.software_name) : ''}</div></div>
      <div class="actions"><button class="btn sm" data-redit>Edit</button><button class="btn sm danger" data-rdel>Hapus</button></div></div>`).join('')
      : '<div class="empty">Tidak ada aturan.</div>';
  } catch (e) { toast(e.message, true); }
}
on('#admRuleUnused', 'click', (ev) => {
  const btn = ev.target.closest('[data-rpick]');
  if (!btn) return;
  $('#r_finding_name_en').value = btn.dataset.rpick;
  $('#r_plugin_name').value = '';
  openRuleForm(null);
  $('#r_finding_name_en').value = btn.dataset.rpick;
  $('#r_plugin_name').focus();
});

function openRuleForm(row) {
  editRulePlugin = row ? row.plugin_name : null;
  RULE_FIELDS.forEach(k => { const el = $('#r_' + k); if (el) el.value = row ? (row[k] ?? '') : ''; });
  $('#admRuleForm').classList.remove('hide');
}
on('#admRuleAdd', 'click', () => openRuleForm(null));
on('#admRuleCancel', 'click', () => $('#admRuleForm').classList.add('hide'));
on('#admRuleQ', 'input', debounce(loadRules, 250));
on('#admRuleSave', 'click', () => withBusy($('#admRuleSave'), 'Menyimpan…', async () => {
  const body = {};
  RULE_FIELDS.forEach(k => body[k] = $('#r_' + k).value);
  try {
    if (editRulePlugin) await api('/api/admin/rules/' + encodeURIComponent(editRulePlugin), jsonOpts('PUT', body));
    else await api('/api/admin/rules', jsonOpts('POST', body));
    toast('Aturan plugin disimpan.');
    $('#admRuleForm').classList.add('hide');
    await loadRules(); await loadAdminOverview();
  } catch (e) { toast(e.message, true); }
}));
on('#admRuleList', 'click', async (ev) => {
  const item = ev.target.closest('[data-rplugin]');
  if (!item) return;
  const plugin = item.dataset.rplugin;
  if (ev.target.dataset.redit !== undefined) {
    openRuleForm(await api('/api/admin/rules?q=' + encodeURIComponent(plugin)).then(r => r.find(x => x.plugin_name === plugin)));
    return;
  }
  if (ev.target.dataset.rdel !== undefined) {
    if (!confirm(`Hapus aturan plugin "${plugin}"?`)) return;
    try { await api('/api/admin/rules/' + encodeURIComponent(plugin), {method:'DELETE'}); toast('Aturan dihapus.'); await loadRules(); await loadAdminOverview(); }
    catch (e) { toast(e.message, true); }
  }
});

async function loadUsers() {
  try {
    const rows = await api('/api/admin/users');
    $('#admUserList').innerHTML = rows.map(u => `<div class="item admin-row" data-uid="${u.id}" data-urole="${esc(u.role)}" data-uname="${esc(u.username)}">
      <div class="pick-body"><div class="title">${esc(u.username)} <span class="badge">${esc(u.role)}</span></div>
        <div class="sub">Login terakhir: ${esc(u.last_login_at || '-')}</div></div>
      <div class="actions"><button class="btn sm" data-uedit>Edit</button><button class="btn sm danger" data-udel>Hapus</button></div></div>`).join('');
  } catch (e) { toast(e.message, true); }
}
function openUserForm(row) {
  editUserId = row ? row.id : null;
  $('#u_username').value = row ? row.username : '';
  $('#u_password').value = '';
  $('#u_role').value = row ? row.role : 'operator';
  $('#u_username').disabled = !!row;
  $('#admUserForm').classList.remove('hide');
}
on('#admUserAdd', 'click', () => openUserForm(null));
on('#admUserCancel', 'click', () => $('#admUserForm').classList.add('hide'));
on('#admUserSave', 'click', () => withBusy($('#admUserSave'), 'Menyimpan…', async () => {
  const username = $('#u_username').value.trim(), password = $('#u_password').value, role = $('#u_role').value;
  try {
    if (editUserId) {
      if (password) await api(`/api/admin/users/${editUserId}/password`, jsonOpts('PUT', {password}));
      await api(`/api/admin/users/${editUserId}/role`, jsonOpts('PUT', {role}));
    } else {
      await api('/api/admin/users', jsonOpts('POST', {username, password, role}));
    }
    toast('Pengguna disimpan.');
    $('#admUserForm').classList.add('hide');
    await loadUsers(); await loadAdminOverview();
  } catch (e) { toast(e.message, true); }
}));
on('#admUserList', 'click', async (ev) => {
  const item = ev.target.closest('[data-uid]');
  if (!item) return;
  const id = Number(item.dataset.uid);
  if (ev.target.dataset.uedit !== undefined) {
    openUserForm({id, username: item.dataset.uname, role: item.dataset.urole});
    return;
  }
  if (ev.target.dataset.udel !== undefined) {
    if (!confirm(`Hapus pengguna "${item.dataset.uname}"?`)) return;
    try { await api('/api/admin/users/' + id, {method:'DELETE'}); toast('Pengguna dihapus.'); await loadUsers(); await loadAdminOverview(); }
    catch (e) { toast(e.message, true); }
  }
});

on('#admImport', 'click', () => withBusy($('#admImport'), 'Mengimpor…', async () => {
  if (!confirm('Import XLSX akan MENIMPA seluruh temuan & aturan yang sudah diedit. Lanjutkan?')) return;
  try {
    const r = await api('/api/admin/rulebook/import', {method:'POST'});
    toast(`Import selesai: ${r.findings} temuan, ${r.rules} aturan.`);
    await loadAdmin();
  } catch (e) { toast(e.message, true); }
}));
on('#admDownload', 'click', () => { window.location.href = '/api/admin/db/download'; });

/* ---------------- klasifikasi infra / web (v3) ---------------- */
let editCatRuleId = null, editOverrideKey = null;

function catLabel(cat) { return cat === 'web' ? 'Web' : 'Infra'; }
function catBadge(cat) { return `<span class="cat-badge c-${cat}">${catLabel(cat)}</span>`; }

async function loadCategories() {
  try {
    const d = await api('/api/admin/categories');
    $('#catStats').textContent = `${(d.rules || []).length} aturan · ${(d.overrides || []).length} override`;
    $('#catRuleList').innerHTML = (d.rules || []).length ? d.rules.map(r => `
      <div class="item admin-row" data-crid="${r.id}">
        <div class="pick-body"><div class="title">${esc(r.pattern)} ${catBadge(r.category)}</div>
          <div class="sub">${esc(r.match_type)} · prioritas ${r.priority}${r.note ? ' · ' + esc(r.note) : ''}</div></div>
        <div class="actions"><button class="btn sm" data-cr-edit>Edit</button><button class="btn sm danger" data-cr-del>Hapus</button></div></div>`).join('')
      : '<div class="empty">Belum ada aturan.</div>';
    $('#catOvList').innerHTML = (d.overrides || []).length ? d.overrides.map(o => `
      <div class="item admin-row" data-cov="${esc(o.finding_key)}">
        <div class="pick-body"><div class="title">${esc(o.finding_key)} ${catBadge(o.category)}</div>
          <div class="sub">${esc(o.note || '-')} · ${esc(o.updated_at || '')}</div></div>
        <div class="actions"><button class="btn sm" data-co-edit>Edit</button><button class="btn sm danger" data-co-del>Hapus</button></div></div>`).join('')
      : '<div class="empty">Belum ada override.</div>';
  } catch (e) { toast(e.message, true); }
}

function openCatRuleForm(row) {
  editCatRuleId = row ? row.id : null;
  $('#k_pattern').value = row ? row.pattern : '';
  $('#k_match_type').value = row ? row.match_type : 'contains';
  $('#k_category').value = row ? row.category : 'infra';
  $('#k_priority').value = row ? row.priority : 50;
  $('#k_note').value = row ? row.note : '';
  $('#catRuleForm').classList.remove('hide');
}
on('#catRuleAdd', 'click', () => openCatRuleForm(null));
on('#catRuleCancel', 'click', () => $('#catRuleForm').classList.add('hide'));
on('#catRuleSave', 'click', () => withBusy($('#catRuleSave'), 'Menyimpan…', async () => {
  const body = {pattern: $('#k_pattern').value, match_type: $('#k_match_type').value,
    category: $('#k_category').value, priority: Number($('#k_priority').value || 0), note: $('#k_note').value};
  try {
    if (editCatRuleId) await api('/api/admin/categories/rules/' + editCatRuleId, jsonOpts('PUT', body));
    else await api('/api/admin/categories/rules', jsonOpts('POST', body));
    toast('Aturan klasifikasi disimpan.'); $('#catRuleForm').classList.add('hide'); await loadCategories();
  } catch (e) { toast(e.message, true); }
}));
on('#catRuleList', 'click', async (ev) => {
  const item = ev.target.closest('[data-crid]'); if (!item) return;
  const id = item.dataset.crid;
  if (ev.target.dataset.crEdit !== undefined) {
    const d = await api('/api/admin/categories');
    openCatRuleForm((d.rules || []).find(r => String(r.id) === id)); return;
  }
  if (ev.target.dataset.crDel !== undefined) {
    if (!confirm('Hapus aturan klasifikasi ini?')) return;
    try { await api('/api/admin/categories/rules/' + id, {method:'DELETE'}); toast('Aturan dihapus.'); await loadCategories(); }
    catch (e) { toast(e.message, true); }
  }
});

function openOverrideForm(row) {
  editOverrideKey = row ? row.finding_key : null;
  $('#o_key').value = row ? row.finding_key : '';
  $('#o_key').disabled = !!row;
  $('#o_category').value = row ? row.category : 'infra';
  $('#o_note').value = row ? row.note : '';
  $('#catOvForm').classList.remove('hide');
}
on('#catOvAdd', 'click', () => openOverrideForm(null));
on('#catOvCancel', 'click', () => $('#catOvForm').classList.add('hide'));
on('#catOvSave', 'click', () => withBusy($('#catOvSave'), 'Menyimpan…', async () => {
  const body = {finding_key: $('#o_key').value, category: $('#o_category').value, note: $('#o_note').value};
  try {
    await api('/api/admin/categories/overrides', jsonOpts('POST', body));
    toast('Override disimpan.'); $('#catOvForm').classList.add('hide'); await loadCategories();
  } catch (e) { toast(e.message, true); }
}));
on('#catOvList', 'click', async (ev) => {
  const item = ev.target.closest('[data-cov]'); if (!item) return;
  const key = item.dataset.cov;
  if (ev.target.dataset.coEdit !== undefined) {
    openOverrideForm({finding_key: key, category: item.querySelector('.cat-badge').classList.contains('c-web') ? 'web' : 'infra'});
    return;
  }
  if (ev.target.dataset.coDel !== undefined) {
    if (!confirm(`Hapus override "${key}"?`)) return;
    try { await api('/api/admin/categories/overrides/' + encodeURIComponent(key), {method:'DELETE'}); toast('Override dihapus.'); await loadCategories(); }
    catch (e) { toast(e.message, true); }
  }
});

/* ---------------- klasifikasi berdasarkan Plugin ID ---------------- */
let selectedPcReportId = null;

async function loadPluginCandidates() {
  try {
    const d = await api('/api/admin/plugin-candidates');
    const box = $('#pcReportList');
    box.innerHTML = (d.reports || []).length ? d.reports.map(r => `
      <div class="item admin-row" data-report-id="${r.id}">
        <div class="pick-body"><div class="title">${esc(r.name)}</div>
          <div class="sub">${r.count} plugin ID tersimpan</div></div>
        <div class="actions"><button class="btn sm" data-pcreport type="button">Pilih</button></div>
      </div>`).join('') : '<div class="empty">Belum ada report tersimpan.</div>';
    if (selectedPcReportId && !(d.reports || []).some(r => String(r.id) === String(selectedPcReportId))) {
      selectedPcReportId = null;
    }
  } catch (e) { /* input manual tetap tersedia */ }
}

on('#pcReportList', 'click', (ev) => {
  const item = ev.target.closest('[data-report-id]');
  if (!item) return;
  selectedPcReportId = item.dataset.reportId;
  document.querySelectorAll('#pcReportList [data-report-id]').forEach(x => x.classList.toggle('active', x === item));
  toast(`Report dipilih: ${item.querySelector('.title').textContent}`);
});

let pcBulkItems = [], pcBulkSelected = new Set(), pcBulkCats = {};

function pcFilteredItems() {
  const q = ($('#pcBulkSearch').value || '').trim().toLowerCase();
  if (!q) return pcBulkItems;
  return pcBulkItems.filter(x =>
    String(x.plugin_id).toLowerCase().includes(q) ||
    String(x.plugin_name || '').toLowerCase().includes(q));
}
function renderPcBulk() {
  const view = pcFilteredItems();
  $('#pcBulkInfo').textContent = `${view.length} / ${pcBulkItems.length} plugin ID · dipilih ${pcBulkSelected.size}`;
  $('#pcBulkList').innerHTML = view.length ? view.map(x => `
    <label class="item admin-row" style="display:flex;gap:10px;align-items:center;cursor:pointer">
      <input type="checkbox" class="pc-bulk-check" value="${esc(x.plugin_id)}" ${pcBulkSelected.has(String(x.plugin_id)) ? 'checked' : ''}>
      <div class="pick-body"><div class="title">${esc(x.plugin_id)} ${pcBulkCats[x.plugin_id] ? catBadge(pcBulkCats[x.plugin_id]) : ''}</div>
        <div class="sub">${esc(x.plugin_name || '-')}</div></div>
    </label>`).join('') : '<div class="empty">Tidak ada Plugin ID yang cocok dengan filter.</div>';
}

async function loadReportPluginIds() {
  if (!selectedPcReportId) return toast('Pilih report terlebih dahulu.', true);
  try {
    const [d, cats] = await Promise.all([
      api('/api/admin/plugin-candidates?report_id=' + encodeURIComponent(selectedPcReportId)),
      api('/api/admin/plugin-categories')
    ]);
    pcBulkCats = {};
    (cats.items || []).forEach(x => { pcBulkCats[x.plugin_id] = x.category; });
    pcBulkItems = d.items || [];
    pcBulkSelected = new Set();
    $('#pcBulkSearch').value = '';
    renderPcBulk();
    $('#pcBulkCard').classList.remove('hide');
  } catch (e) { toast(e.message, true); }
}

on('#pcLoadReport', 'click', loadReportPluginIds);
on('#pcBulkSearch', 'input', renderPcBulk);
on('#pcBulkList', 'change', (ev) => {
  const c = ev.target.closest('.pc-bulk-check'); if (!c) return;
  if (c.checked) pcBulkSelected.add(c.value); else pcBulkSelected.delete(c.value);
  $('#pcBulkInfo').textContent = `${pcFilteredItems().length} / ${pcBulkItems.length} plugin ID · dipilih ${pcBulkSelected.size}`;
});
on('#pcCheckAll', 'click', () => {
  pcFilteredItems().forEach(x => pcBulkSelected.add(String(x.plugin_id)));
  renderPcBulk();
});
on('#pcUncheckAll', 'click', () => { pcBulkSelected.clear(); renderPcBulk(); });
on('#pcBulkApply', 'click', async () => {
  const ids = [...pcBulkSelected];
  if (!ids.length) return toast('Centang minimal satu Plugin ID.', true);
  const category = $('#pcBulkCategory').value;
  try {
    for (const pid of ids) {
      await api('/api/admin/plugin-categories', jsonOpts('POST', {
        plugin_id: pid, category: category, note: 'Dari report #' + selectedPcReportId
      }));
    }
    toast(`${ids.length} Plugin ID disimpan sebagai ${category}.`);
    await loadPluginCategories();
    await loadReportPluginIds();
  } catch (e) { toast(e.message, true); }
});

on('#pcKeywordForm', 'submit', async (ev) => {
  ev.preventDefault();
  const body = {
    keywords: $('#pcKeywords').value,
    category: $('#pcKeywordCategory').value,
    make_rule: $('#pcKeywordRule').checked,
    note: 'Klasifikasi massal kata kunci'
  };
  try {
    const d = await api('/api/admin/plugin-categories/bulk-keyword', jsonOpts('POST', body));
    $('#pcKeywordResult').textContent =
      `${d.matched} Plugin ID cocok (${d.keywords.join(', ')}) → ${d.category}` +
      (d.rule_created ? ' · aturan otomatis dibuat untuk report baru' : '');
    toast(`${d.matched} Plugin ID disimpan sebagai ${d.category}.`);
    await loadPluginCategories();
    if (!$('#pcBulkCard').classList.contains('hide')) await loadReportPluginIds();
  } catch (e) { toast(e.message, true); }
});

async function loadPluginCategories() {
  try {
    const d = await api('/api/admin/plugin-categories');
    $('#pcList').innerHTML = (d.items || []).length ? d.items.map(x => `
      <div class="item admin-row" data-pid="${esc(x.plugin_id)}">
        <div class="pick-body"><div class="title">${esc(x.plugin_id)} ${catBadge(x.category)}</div>
          <div class="sub">${esc(x.note || '-')} · ${esc(x.updated_at || '')}</div></div>
        <div class="actions">
          <button class="btn sm" data-pcmove="infra" ${x.category === 'infra' ? 'disabled' : ''}>Ke Infra</button>
          <button class="btn sm" data-pcmove="web" ${x.category === 'web' ? 'disabled' : ''}>Ke Web</button>
          <button class="btn sm danger" data-pcdel>Hapus</button>
        </div>
      </div>`).join('') : '<div class="empty">Belum ada klasifikasi Plugin ID.</div>';
  } catch (e) { toast(e.message, true); }
}
on('#pcRefresh', 'click', loadPluginCategories);
on('#pluginCatForm', 'submit', async (ev) => {
  ev.preventDefault();
  const body = {plugin_id: $('#pcId').value.trim(), category: $('#pcCategory').value, note: $('#pcNote').value};
  try {
    await api('/api/admin/plugin-categories', jsonOpts('POST', body));
    toast('Klasifikasi Plugin ID disimpan.');
    $('#pcId').value = ''; $('#pcNote').value = '';
    await loadPluginCategories();
  } catch (e) { toast(e.message, true); }
});
on('#pcList', 'click', async (ev) => {
  const item = ev.target.closest('[data-pid]'); if (!item) return;
  const pid = item.dataset.pid;
  const move = ev.target.dataset.pcmove;
  if (move) {
    try {
      const r = await api('/api/admin/plugin-categories', jsonOpts('POST', {
        plugin_id: pid, category: move, note: 'Pindah cepat dari menu'
      }));
      toast(`${pid} → ${move}${r.synced_reports ? ' · ' + r.synced_reports + ' report tersinkron' : ''}`);
      await loadPluginCategories();
      await loadPluginCandidates();
      if (!$('#pcBulkCard').classList.contains('hide')) await loadReportPluginIds();
    } catch (e) { toast(e.message, true); }
    return;
  }
  if (ev.target.dataset.pcdel === undefined) return;
  if (!confirm(`Hapus klasifikasi Plugin ID ${pid}?`)) return;
  try { await api('/api/admin/plugin-categories/' + encodeURIComponent(pid), {method:'DELETE'}); toast('Dihapus.'); await loadPluginCategories(); }
  catch (e) { toast(e.message, true); }
});

/* ---------------- alur v4: pilih → ringkasan → riwayat ---------------- */
document.querySelectorAll('.seg-btn').forEach(b => b.addEventListener('click', () => {
  activeSource = b.dataset.source;
  document.querySelectorAll('.seg-btn').forEach(x => x.classList.toggle('active', x === b));
  $('#source-live').classList.toggle('hide', activeSource !== 'live');
  $('#source-upload').classList.toggle('hide', activeSource !== 'upload');
  refreshSelectionBar();
}));

on('#btnSummary', 'click', () => withBusy($('#btnSummary'), 'Membuat…', async () => {
  const name = $('#reportName').value.trim();
  const ids = [...(activeSource === 'live' ? liveSelected : uploadSelected)];
  if (!ids.length) return toast('Centang minimal satu scan/file.', true);
  try {
    const d = activeSource === 'live'
      ? await api(`/api/servers/${$('#liveServer').value}/scans/summary`, jsonOpts('POST', {scan_ids: ids, report_name: name}))
      : await api('/api/uploads/summary', jsonOpts('POST', {ids, report_name: name}));
    summaryContext = {source: activeSource, ids, name};
    showResult('#summaryResult', d);
    goStep('summary');
  } catch (e) { toast(e.message, true); }
}));

on('#btnBackSource', 'click', () => goStep('source'));
on('#btnDocx', 'click', () => {
  const draft = collectDraft('#summaryResult');
  if (!draft) return toast('Buat ringkasan terlebih dahulu.', true);
  const name = draft.meta.name || 'Laporan Nessus';
  openPostReport('/api/reports/docx-form',
    {name, meta: {...draft.meta, name}, findings: draft.findings});
});
on('#btnHtml', 'click', () => {
  const draft = collectDraft('#summaryResult');
  if (!draft) return toast('Buat ringkasan terlebih dahulu.', true);
  const ctx = summaryContext || {};
  const extra = ctx.source === 'live'
    ? {server_id: Number($('#liveServer').value), scan_ids: ctx.ids}
    : {};
  openPostReport('/api/reports/html-form',
    {name: draft.meta.name, meta: draft.meta, findings: draft.findings, ...extra});
});
on('#btnSave', 'click', () => withBusy($('#btnSave'), 'Menyimpan…', async () => {
  const draft = collectDraft('#summaryResult');
  if (!draft) return toast('Buat ringkasan terlebih dahulu.', true);
  try {
    const r = await api('/api/reports', jsonOpts('POST',
      {name: draft.meta.name, source: 'custom', meta: draft.meta, findings: draft.findings}));
    toast(`Report "${r.name}" tersimpan.`);
    await loadReports();
    goStep('reports');
  } catch (e) { toast(e.message, true); }
}));

loadHealth();
loadServers();
loadUploads();
loadReports();
loadMe();
