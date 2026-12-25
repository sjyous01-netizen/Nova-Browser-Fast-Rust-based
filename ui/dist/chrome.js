/* Nova Browser chrome — vanilla JS, no build step (withGlobalTauri). */
const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;

const $ = (id) => document.getElementById(id);
const state = {
  tabs: [], activeId: null, page: 'newtab', suggestSel: -1,
  lastVerdict: null, blockedUrl: null, blockedBypassable: false,
  category: localStorage.getItem('nova.cat') || 'top',
};

/* ---------- tabs ---------- */
function renderTabs() {
  const el = $('tabs'); el.innerHTML = '';
  for (const t of state.tabs) {
    const d = document.createElement('div');
    d.className = 'tab' + (t.id === state.activeId ? ' active' : '')
      + (t.pinned ? ' pinned' : '') + (t.state === 'Hibernated' ? ' hibernated' : '');
    d.title = t.title || t.url;
    d.innerHTML = (t.pinned ? '📌 ' : '') +
      `<span class="t-title">${esc(t.title || t.url || 'New Tab')}</span>` +
      (t.muted ? ' <span class="t-mute">🔇</span>' : '') +
      `<button class="t-close" title="Close">✕</button>`;
    d.onclick = (e) => { if (e.target.classList.contains('t-close')) { closeTab(t.id); } else activateTab(t.id); };
    d.onauxclick = (e) => { if (e.button === 1) closeTab(t.id); };
    el.appendChild(d);
  }
}
async function newTab(url) { const r = await invoke('tab_new', url ? { url } : {}); state.tabs = r.tabs; state.activeId = r.created.id; showPage(url ? null : 'newtab'); renderTabs(); }
async function closeTab(id) { await invoke('tab_close', { id }); state.tabs = state.tabs.filter(t => t.id !== id); if (state.activeId === id) { state.activeId = state.tabs[0]?.id || null; } if (!state.tabs.length) newTab(); renderTabs(); }
async function activateTab(id) {
  const r = await invoke('tab_activate', { id });
  if (r) { state.tabs = r.tabs; state.activeId = r.activated; }
  const t = state.tabs.find(x => x.id === id);
  showPage(t && t.url.startsWith('nova://') ? t.url.replace('nova://', '') : null);
  renderTabs();
}

/* ---------- pages ---------- */
const PAGES = ['newtab','blocked','settings','history','bookmarks','downloads','monitor','vault'];
function showPage(name) {
  state.page = name || 'web';
  for (const p of PAGES) { const el = $('page-' + p); if (el) el.hidden = (p !== name); }
  $('webviews').style.display = name ? 'none' : 'block';
  if (name === 'newtab') renderNewTab();
  if (name === 'history') renderHistory();
  if (name === 'bookmarks') renderBookmarks();
  if (name === 'downloads') renderDownloads();
  if (name === 'monitor') renderMonitor();
  if (name === 'vault') renderVault();
  if (name === 'settings') renderSettings();
}

/* ---------- navigation ---------- */
async function navigate(input) {
  const res = await invoke('omnibox_resolve', { input });
  if (res.kind === 'none') return;
  if (res.kind === 'internal') { const p = res.target.replace('nova://', ''); showPage(PAGES.includes(p) ? p : 'newtab'); return; }
  // Shield gate: check BEFORE loading anything.
  const check = await invoke('nav_check', { url: res.target });
  emitShield(check.verdict);
  if (!check.allowed) { showBlocked(check.verdict, check.bypassable); return; }
  // Load in a real webview frame (Tauri multiwebview or sandboxed iframe fallback).
  loadInWebview(res.target);
  invoke('nav_visited', { url: res.target, title: res.target, verdict: 'allow' });
  $('omnibox-input').value = res.target;
}
function loadInWebview(url) {
  showPage(null);
  const holder = $('webviews');
  holder.innerHTML = '';
  const wv = document.createElement('iframe');
  wv.src = url; wv.className = 'active'; wv.referrerPolicy = 'strict-origin-when-cross-origin';
  wv.sandbox = 'allow-scripts allow-forms allow-same-origin allow-popups';
  holder.appendChild(wv);
  // Farbling script: fetch and run inside frame when same-origin allows;
  // cross-origin frames are protected at the network/DNS layer instead.
  invoke('fingerprint_script', { origin: new URL(url).origin }).then(js => {
    if (js) { try { wv.contentWindow.eval(js); } catch (_) { /* cross-origin: skip */ } }
  });
}

/* ---------- blocked interstitial ---------- */
function showBlocked(verdict, bypassable) {
  state.lastVerdict = verdict; state.blockedBypassable = bypassable;
  const page = $('page-blocked'); page.hidden = false;
  for (const p of PAGES) if (p !== 'blocked') $('page-' + p).hidden = true;
  $('webviews').style.display = 'none';
  const signals = (verdict.signals || []).map(s => `<li><b>${esc(s.code)}</b> — ${esc(s.evidence)}</li>`).join('');
  page.innerHTML = `
    <div class="bl-icon">🛡️</div>
    <div class="bl-title">Phishing threat blocked</div>
    <div>Nova Shield stopped this page: <span class="bl-host">${esc(verdict.host || verdict.url)}</span></div>
    <div class="bl-reason">${esc(verdict.primary_reason || 'This site matched a known phishing or fraud pattern.')}</div>
    ${signals ? `<ul class="bl-evidence">${signals}</ul>` : ''}
    <div class="bl-actions">
      <button class="btn primary" onclick="history.back();showPage('newtab')">Go back</button>
      <button class="btn danger" onclick="reportBlocked()">Report this site</button>
      ${bypassable ? `<button class="btn" onclick="bypassBlocked()">Proceed anyway (risky)</button>` : `<span style="color:#ff8f94;font-size:.8rem">Strict mode: this block cannot be bypassed.</span>`}
    </div>`;
  $('shield-dot').classList.add('alert');
}
window.reportBlocked = async () => { if (!state.lastVerdict) return; try { await invoke('threat_report', { url: state.lastVerdict.url, host: state.lastVerdict.host }); status('Reported. Thank you!'); } catch (e) { status(String(e)); } };
window.bypassBlocked = async () => { if (state.lastVerdict) { await invoke('nav_bypass_accepted', { url: state.lastVerdict.url, reason: state.lastVerdict.primary_reason || '' }); loadInWebview(state.lastVerdict.effective_url || state.lastVerdict.url); } };

/* ---------- omnibox ---------- */
let suggestTimer = null;
$('omnibox-input').addEventListener('input', () => {
  clearTimeout(suggestTimer);
  const q = $('omnibox-input').value;
  suggestTimer = setTimeout(async () => {
    if (!q.trim()) { $('suggest-pop').hidden = true; return; }
    const items = await invoke('omnibox_suggest', { input: q, limit: 8 });
    const pop = $('suggest-pop');
    if (!items.length) { pop.hidden = true; return; }
    pop.innerHTML = items.map(s =>
      `<div class="suggest-item" data-target="${escAttr(s.target)}">
         <span class="s-title">${esc(s.title)}</span><span class="s-detail">${esc(s.detail || '')}</span></div>`).join('');
    pop.hidden = false; state.suggestSel = -1;
    pop.querySelectorAll('.suggest-item').forEach(el => el.onclick = () => { pop.hidden = true; navigate(el.dataset.target); });
  }, 120);
});
$('omnibox-input').addEventListener('keydown', async (e) => {
  const pop = $('suggest-pop'); const items = [...pop.querySelectorAll('.suggest-item')];
  if (e.key === 'Enter') { pop.hidden = true; const sel = items[state.suggestSel]; navigate(sel ? sel.dataset.target : $('omnibox-input').value); }
  else if (e.key === 'ArrowDown' && items.length) { state.suggestSel = (state.suggestSel + 1) % items.length; paintSel(items); }
  else if (e.key === 'ArrowUp' && items.length) { state.suggestSel = (state.suggestSel - 1 + items.length) % items.length; paintSel(items); }
  else if (e.key === 'Escape') pop.hidden = true;
});
function paintSel(items) { items.forEach((el, i) => el.classList.toggle('sel', i === state.suggestSel)); }

/* ---------- new tab (Discover) ---------- */
const CATS = [['top','Top'],['tech','Tech'],['business','Business'],['sports','Sports'],['entertainment','Entertainment'],['science','Science'],['health','Health']];
async function renderNewTab() {
  const page = $('page-newtab');
  if (!page.dataset.built) {
    page.innerHTML = `
      <div class="nt-header"><div class="nt-logo">Nova <b>Discover</b></div></div>
      <div class="nt-search"><input id="nt-search" type="text" placeholder="Search the web…"></div>
      <div class="trending-strip" id="trending-strip"></div>
      <div class="cat-tabs" id="cat-tabs"></div>
      <div class="feed-grid" id="feed-grid"></div>`;
    page.dataset.built = '1';
    $('nt-search').addEventListener('keydown', e => { if (e.key === 'Enter') navigate(e.target.value); });
  }
  // categories (memory of last tab)
  const cats = $('cat-tabs');
  cats.innerHTML = CATS.map(([k, l]) => `<button class="cat-tab ${k === state.category ? 'active' : ''}" data-cat="${k}">${l}</button>`).join('');
  cats.querySelectorAll('.cat-tab').forEach(b => b.onclick = () => { state.category = b.dataset.cat; localStorage.setItem('nova.cat', b.dataset.cat); renderNewTab(); });
  // skeletons then cached content (stale-while-revalidate feel)
  const grid = $('feed-grid');
  grid.innerHTML = Array(8).fill('<div class="skeleton"></div>').join('');
  let items = [];
  try { items = await invoke('discover_items', { category: state.category, limit: 60 }); } catch (_) {}
  if (!items.length && state.category !== 'top') { state.category = 'top'; return renderNewTab(); }
  grid.innerHTML = items.map(i => cardHtml(i)).join('') || '<p style="padding:20px;color:var(--fg-dim)">No stories yet — feeds refresh in the background.</p>';
  bindCards(grid);
  // trending strip
  let trends = []; try { trends = await invoke('discover_trending'); } catch (_) {}
  $('trending-strip').innerHTML = (trends || []).map(t =>
    `<button class="trend-chip" data-url="${escAttr(t.url)}">📈 ${esc(t.title)} · ${esc(t.source_count)} sources</button>`).join('');
  $('trending-strip').querySelectorAll('.trend-chip').forEach(b => b.onclick = () => navigate(b.dataset.url));
  // nt search also offers discover search
  $('nt-search').oninput = debounce(async (e) => {
    const q = e.target.value.trim(); if (q.length < 3) return;
    const hits = await invoke('discover_search', { q });
    grid.innerHTML = hits.map(i => cardHtml(i)).join('') || '<p style="padding:20px;color:var(--fg-dim)">No matches.</p>';
    bindCards(grid);
  }, 300);
}
function cardHtml(i) {
  const img = i.image_url ? `<img loading="lazy" src="${escAttr(i.image_url)}" onerror="this.parentElement.textContent='📰'">` : '📰';
  return `<div class="feed-card" data-url="${escAttr(i.url)}" data-id="${i.id}">
    <div class="fc-img">${img}</div>
    <div class="fc-body"><div class="fc-title">${esc(i.title)}</div>
    <div class="fc-src">${esc(i.source_name)} · ${timeAgo(i.published_at)} <span class="rl" data-rl="${i.id}" title="Read later">🔖</span></div></div></div>`;
}
function bindCards(grid) {
  grid.querySelectorAll('.feed-card').forEach(c => {
    c.onclick = (e) => { if (e.target.classList.contains('rl')) { invoke('discover_item_read_later', { id: +e.target.dataset.rl, rl: true }); invoke('read_later_save', { url: c.dataset.url, title: c.querySelector('.fc-title').textContent }); e.target.textContent = '✅'; return; } navigate(c.dataset.url); };
  });
}

/* ---------- history / bookmarks / downloads / monitor / vault / settings ---------- */
async function renderHistory() {
  const items = await invoke('history_recent', { limit: 100 });
  $('page-history').innerHTML = `<h2>History</h2><div class="card"><button class="btn danger" onclick="invoke('history_clear').then(renderHistory)">Clear all</button></div><div class="card">${items.map(h =>
    `<div class="list-row"><span class="grow"><a onclick="navigate('${escAttr(h.url)}')">${esc(h.title || h.url)}</a><br><small style="color:var(--fg-dim)">${esc(h.url)}</small></span><small>${timeAgo(h.last_visit)} · ${h.visit_count}×</small></div>`).join('') || '<p style="color:var(--fg-dim)">No history yet.</p>'}</div>`;
  window.invoke = invoke;
}
async function renderBookmarks() {
  const data = await invoke('bookmarks_all');
  $('page-bookmarks').innerHTML = `<h2>Bookmarks</h2><div class="card">${(data.bookmarks || []).map(b =>
    `<div class="list-row"><span class="grow"><a onclick="navigate('${escAttr(b.url)}')">${esc(b.title)}</a></span><small>${(b.tags || []).join(', ')}</small></div>`).join('') || '<p style="color:var(--fg-dim)">Nothing bookmarked yet. Press ☆ in the address bar.</p>'}</div>
    <h3>Read Later</h3><div class="card" id="rl-list"></div>`;
  const rl = await invoke('read_later_list');
  $('rl-list').innerHTML = rl.map(b => `<div class="list-row"><span class="grow"><a onclick="navigate('${escAttr(b.url)}')">${esc(b.title)}</a></span></div>`).join('') || '<p style="color:var(--fg-dim)">Empty.</p>';
}
async function renderDownloads() {
  const items = await invoke('downloads_list');
  $('page-downloads').innerHTML = `<h2>Downloads</h2><div class="card">${items.map(d =>
    `<div class="list-row"><span class="grow">${esc(d.filename)}<br><small>${esc(d.url)}</small></span><small>${fmtBytes(d.received)}/${d.total_bytes ? fmtBytes(d.total_bytes) : '?'} · ${esc(d.state)}</small></div>`).join('') || '<p style="color:var(--fg-dim)">No downloads yet.</p>'}</div>`;
}
async function renderMonitor() {
  const s = await invoke('threat_summary', { days: 7 });
  const recent = await invoke('threat_recent', { limit: 50 });
  $('page-monitor').innerHTML = `<h2>Threat Monitor — last 7 days</h2>
    <div class="stat-grid">
      <div class="stat"><div class="n">${s.total_events}</div><div class="l">Total events</div></div>
      <div class="stat red"><div class="n">${s.blocked}</div><div class="l">Blocked</div></div>
      <div class="stat amber"><div class="n">${s.warned}</div><div class="l">Warned</div></div>
      <div class="stat"><div class="n">${s.reported}</div><div class="l">Reported by you</div></div>
    </div>
    <div class="card"><h3>Top threat hosts</h3>${(s.top_threat_hosts || []).map(([h, n]) => `<div class="list-row"><span class="grow">${esc(h)}</span><b>${n}</b></div>`).join('') || '<p style="color:var(--fg-dim)">Clean week. 🎉</p>'}</div>
    <div class="card"><h3>Recent events</h3>${recent.map(t => `<div class="list-row"><span class="grow">${esc(t.url)}</span><small>${esc(t.action)} · ${esc(t.layer)} · ${timeAgo(t.timestamp)}</small></div>`).join('')}</div>`;
}
async function renderVault() {
  const st = await invoke('vault_status');
  const page = $('page-vault');
  if (st.status !== 'Unlocked') {
    page.innerHTML = `<h2>Password Vault</h2><div class="card"><p style="margin-bottom:12px">The vault is locked. Master key lives in your OS keychain (argon2id + chacha20poly1305).</p><button class="btn primary" id="vault-unlock">Unlock</button></div>`;
    $('vault-unlock').onclick = async () => { try { await invoke('vault_unlock'); renderVault(); } catch (e) { alert(e); } };
    return;
  }
  const entries = await invoke('vault_entries', {});
  let reuse = []; try { reuse = await invoke('vault_reuse_scan'); } catch (_) {}
  page.innerHTML = `<h2>Password Vault</h2>
    <div class="card"><h3>Save a credential</h3>
      <div class="form-row"><label>Domain</label><input id="v-domain" type="text" placeholder="example.com"></div>
      <div class="form-row"><label>Username</label><input id="v-user" type="text"></div>
      <div class="form-row"><label>Password</label><input id="v-pass" type="password"></div>
      <p id="v-strength" style="margin:8px 0;color:var(--fg-dim)"></p>
      <button class="btn primary" id="v-save">Save</button></div>
    ${reuse.length ? `<div class="card"><h3>⚠️ Reused passwords</h3>${reuse.map(g => `<div class="list-row"><span class="grow">${g.map(esc).join(' ↔ ')}</span></div>`).join('')}</div>` : ''}
    <div class="card"><h3>Saved credentials</h3>${entries.map(e =>
      `<div class="list-row"><span class="grow">${esc(e.domain)} — ${esc(e.username)} <small>(strength ${e.strength}/4)</small></span>
       <button class="btn" data-reveal="${e.id}">Reveal</button><button class="btn danger" data-del="${e.id}">Delete</button></div>`).join('') || '<p style="color:var(--fg-dim)">Nothing saved yet.</p>'}</div>`;
  $('v-pass').oninput = debounce(async (e) => { const s = await invoke('vault_strength', { password: e.target.value }); $('v-strength').textContent = 'Strength: ' + '▮'.repeat(s + 1) + '▯'.repeat(4 - s) + ` (${s}/4)`; }, 200);
  $('v-save').onclick = async () => { try { await invoke('vault_save', { domain: $('v-domain').value, username: $('v-user').value, password: $('v-pass').value }); renderVault(); } catch (e) { alert(e); } };
  page.querySelectorAll('[data-reveal]').forEach(b => b.onclick = async () => { alert(await invoke('vault_reveal', { id: b.dataset.reveal })); });
  page.querySelectorAll('[data-del]').forEach(b => b.onclick = async () => { await invoke('vault_delete', { id: b.dataset.del }); renderVault(); });
}
async function renderSettings() {
  const cfg = await invoke('config_get');
  const page = $('page-settings');
  const sw = (id, label, checked, hint='') => `<div class="form-row"><label>${label}<small>${hint}</small></label>
    <label class="switch"><input type="checkbox" id="${id}" ${checked ? 'checked' : ''}><span></span></label></div>`;
  page.innerHTML = `<h2>Settings</h2>
    <div class="card"><h3>Shield</h3>
      <div class="form-row"><label>Mode</label><select id="s-mode">
        <option value="Balanced" ${cfg.shield.mode === 'Balanced' ? 'selected' : ''}>Balanced</option>
        <option value="Strict" ${cfg.shield.mode === 'Strict' ? 'selected' : ''}>Strict (zero tolerance)</option></select></div>
      ${sw('s-rep', 'Cloud reputation lookups', cfg.shield.enable_reputation_api, 'Safe Browsing v4 when local layers are uncertain')}
      ${sw('s-age', 'Domain-age checks (RDAP)', cfg.shield.enable_domain_age)}
      ${sw('s-vt', 'VirusTotal download checks', cfg.shield.enable_virustotal, 'Needs API key')}</div>
    <div class="card"><h3>Privacy</h3>
      ${sw('s-fp', 'Anti-fingerprinting (farbling)', cfg.fingerprint.enabled, 'Canvas/WebGL/Audio noise per site')}
      ${sw('s-geo', 'Country detection for Discover', cfg.discover.geo_enabled, 'One ipwho.is call, 7-day cache')}
      <div class="form-row"><label>Country override</label><input id="s-country" type="text" placeholder="e.g. IN" value="${cfg.discover.country_override || ''}" style="width:90px"></div></div>
    <div class="card"><h3>Appearance & Behavior</h3>
      <div class="form-row"><label>Theme</label><select id="s-theme">
        <option value="dark" ${cfg.appearance.theme === 'dark' ? 'selected' : ''}>Dark</option>
        <option value="light" ${cfg.appearance.theme === 'light' ? 'selected' : ''}>Light</option></select></div>
      ${sw('s-restore', 'Restore session on startup', cfg.behavior.restore_session)}</div>
    <button class="btn primary" id="s-save">Save settings</button>`;
  $('s-save').onclick = async () => {
    cfg.shield.mode = $('s-mode').value; cfg.shield.enable_reputation_api = $('s-rep').checked;
    cfg.shield.enable_domain_age = $('s-age').checked; cfg.shield.enable_virustotal = $('s-vt').checked;
    cfg.fingerprint.enabled = $('s-fp').checked; cfg.discover.geo_enabled = $('s-geo').checked;
    cfg.behavior.restore_session = $('s-restore').checked;
    const c = $('s-country').value.trim().toUpperCase();
    cfg.discover.country_override = /^[A-Z]{2}$/.test(c) ? c : null;
    cfg.appearance.theme = $('s-theme').value;
    try { await invoke('config_set', { config: cfg }); document.documentElement.dataset.theme = cfg.appearance.theme; status('Settings saved'); } catch (e) { alert(e); }
  };
}

/* ---------- events ---------- */
function emitShield(v) { if (v && v.action && v.action !== 'Allow') $('shield-dot').classList.add('alert'); else $('shield-dot').classList.remove('alert'); }
function status(t) { $('status-text').textContent = t; setTimeout(() => { if ($('status-text').textContent === t) $('status-text').textContent = ''; }, 4000); }
listen('downloads://progress', (e) => { const p = e.payload; const el = $('dl-progress'); el.hidden = false; el.textContent = `⬇ ${fmtBytes(p.received)}${p.total ? ' / ' + fmtBytes(p.total) : ''}`; });
listen('downloads://done', (e) => { $('dl-progress').hidden = true; status('Download ' + e.payload.state); });
listen('vault://locked', () => status('Vault auto-locked'));
listen('vault://mismatch', (e) => { alert('⚠️ ' + (e.payload.warning || 'Password typed on a different domain — possible phishing!')); });
listen('shield://content', (e) => { const v = e.payload; if (v.action === 'Block') showBlocked(v, false); else status('Shield warning: ' + (v.primary_reason || '')); });
listen('discover://refreshed', () => { if (state.page === 'newtab') renderNewTab(); });
listen('menu://action', (e) => {
  const m = { m_new_tab: () => newTab(), m_close_tab: () => closeTab(state.activeId), m_find: () => status('Find in page: Ctrl+F'), m_back: () => history.back(), m_forward: () => history.forward(), m_show_history: () => showPage('history') };
  (m[e.payload] || (() => {}))();
});

/* ---------- helpers ---------- */
function esc(s) { return String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])); }
function escAttr(s) { return esc(s).replace(/"/g, '&quot;'); }
function timeAgo(ts) { if (!ts) return ''; const s = Date.now() / 1000 - ts; if (s < 60) return 'now'; if (s < 3600) return Math.floor(s / 60) + 'm'; if (s < 86400) return Math.floor(s / 3600) + 'h'; return Math.floor(s / 86400) + 'd'; }
function fmtBytes(n) { if (!n) return '0 B'; const u = ['B', 'KB', 'MB', 'GB']; let i = 0; while (n >= 1024 && i < 3) { n /= 1024; i++; } return n.toFixed(i ? 1 : 0) + ' ' + u[i]; }
function debounce(fn, ms) { let t; return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); }; }

/* ---------- wiring ---------- */
$('newtab-btn').onclick = () => newTab();
$('back-btn').onclick = () => history.back();
$('fwd-btn').onclick = () => history.forward();
$('reload-btn').onclick = () => { if (state.page === 'web') navigate($('omnibox-input').value); else showPage(state.page); };
$('menu-btn').onclick = (e) => { e.stopPropagation(); $('menu-pop').hidden = !$('menu-pop').hidden; };
document.addEventListener('click', () => { $('menu-pop').hidden = true; });
$('menu-pop').querySelectorAll('[data-page]').forEach(b => b.onclick = () => showPage(b.dataset.page));
$('shield-btn').onclick = () => showPage('monitor');
$('star-btn').onclick = async () => { const url = $('omnibox-input').value; if (!url) return; try { await invoke('bookmark_add', { url, title: url }); $('star-btn').textContent = '★'; status('Bookmarked'); } catch (e) { alert(e); } };
$('update-check-btn').onclick = async () => { try { const r = await invoke('update_check'); status(r.available ? 'Update available: v' + r.version : 'You are up to date'); } catch (e) { status('Update check failed: ' + e); } };
document.addEventListener('keydown', (e) => {
  if (!(e.ctrlKey || e.metaKey)) return;
  const k = e.key.toLowerCase();
  if (k === 't') { e.preventDefault(); newTab(); }
  else if (k === 'w') { e.preventDefault(); closeTab(state.activeId); }
  else if (k === 'l') { e.preventDefault(); $('omnibox-input').focus(); $('omnibox-input').select(); }
  else if (k === 'f') { e.preventDefault(); status('Find-in-page arrives with the reader phase'); }
  else if (k === 'd') { e.preventDefault(); $('star-btn').click(); }
  else if (e.shiftKey && k === 't') { e.preventDefault(); invoke('session_restore').then(r => { if (r.tabs && r.tabs.length) { status('Restored ' + r.tabs.length + ' tabs'); } }); }
});
document.addEventListener('DOMContentLoaded', async () => {
  // Restore session tabs into the strip.
  try { const r = await invoke('session_restore'); if (r.tabs && r.tabs.length) { state.tabs = r.tabs.map(t => ({ id: t.id, url: t.url, title: t.title, pinned: t.pinned, muted: t.muted, loading: false, state: t.hibernated ? 'Hibernated' : 'Active' })); state.activeId = state.tabs[0].id; renderTabs(); } } catch (_) {}
  const onboarded = await invoke('onboarding_status');
  if (!onboarded) { status('Welcome to Nova! Shield is on. 🛡'); invoke('onboarding_done'); }
  newTab();
});
