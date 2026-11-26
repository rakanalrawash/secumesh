'use strict';
// All dynamic content is inserted with textContent / DOM nodes (never innerHTML), because scan output comes from untrusted sites.
const $app = document.getElementById('app');
const $who = document.getElementById('who');
let me = null;

const h = (tag, attrs, ...kids) => {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else if (k === 'class') el.className = v;
    else if (v !== false && v != null) el.setAttribute(k, v);
  }
  for (const c of kids.flat()) if (c != null) el.append(c.nodeType ? c : document.createTextNode(String(c)));
  return el;
};

async function api(path, method = 'GET', body) {
  const r = await fetch('/api' + path, {
    method, credentials: 'same-origin',
    headers: { 'content-type': 'application/json', 'x-secumesh': '1' },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(data.error || 'Request failed'), { status: r.status });
  return data;
}
const fmt = (ms) => new Date(ms).toLocaleString();

// ---------- Auth ----------
function authView(mode = 'login') {
  const err = h('div', { class: 'err', hidden: true, role: 'alert' });
  const email = h('input', { type: 'email', id: 'email', autocomplete: 'email', required: true });
  const pw = h('input', { type: 'password', id: 'pw', autocomplete: mode === 'login' ? 'current-password' : 'new-password', required: true });
  const btn = h('button', { type: 'submit' }, mode === 'login' ? 'Sign in' : 'Create account');
  const form = h('form', {
    onsubmit: async (e) => {
      e.preventDefault(); btn.disabled = true; err.hidden = true;
      try { me = await api(mode === 'login' ? '/login' : '/register', 'POST', { email: email.value, password: pw.value }); main(); }
      catch (x) { err.textContent = x.message; err.hidden = false; btn.disabled = false; }
    },
  },
  h('label', { for: 'email' }, 'Email'), email,
  h('label', { for: 'pw' }, mode === 'login' ? 'Password' : 'Password (at least 10 characters)'), pw,
  h('div', { style: 'margin-top:16px' }, btn), err);
  $app.replaceChildren(h('div', { class: 'card' },
    h('h1', {}, 'Check a website against the OWASP Top 10:2025'),
    h('p', { class: 'sub' }, mode === 'login' ? 'Sign in to run scans.' : 'Create an account to run scans.'),
    form,
    h('p', { class: 'sub', style: 'margin-top:16px' }, mode === 'login' ? 'New here? ' : 'Already have an account? ',
      h('button', { class: 'row-link', type: 'button', onclick: () => authView(mode === 'login' ? 'register' : 'login') }, mode === 'login' ? 'Create an account' : 'Sign in'))));
}

// ---------- Results ----------
function resultView(r) {
  const color = r.score >= 80 ? 'var(--pass)' : r.score >= 50 ? 'var(--warn)' : 'var(--fail)';
  const label = { pass: 'Pass', warn: 'Issues', fail: 'Fail', manual: 'Manual' };
  const sevText = { high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
  return h('div', { class: 'card' },
    h('div', { class: 'score' }, h('span', { class: 'n', style: 'color:' + color }, r.score), h('div', {}, h('h2', { style: 'margin:0' }, 'Security score out of 100'), h('small', {}, r.target + ' · ' + (r.durationMs / 1000).toFixed(1) + 's'))),
    h('div', { class: 'mesh', role: 'list' }, r.categories.map((c) =>
      h('div', { class: 'tile ' + c.status, role: 'listitem', title: c.name }, h('b', {}, c.id), h('span', {}, label[c.status] + (c.count ? ' (' + c.count + ')' : ''))))),
    h('p', { class: 'sub' }, 'A09 (logging and alerting) cannot be tested from outside and needs a manual review.'),
    r.findings.length ? r.findings.map((f) => h('div', { class: 'f ' + f.sev },
      h('div', { class: 'meta' }, f.cat + ' ' + (r.categories.find((c) => c.id === f.cat) || {}).name + ' · ' + sevText[f.sev]),
      h('h3', {}, f.title), h('p', {}, f.detail))) : h('p', {}, 'No findings. Nice.'));
}

// ---------- Tabs ----------
function main() {
  $who.replaceChildren(
    h('span', {}, me.email), h('span', { class: 'badge ' + me.role }, me.role === 'admin' ? 'Security Admin' : 'User'),
    h('button', { class: 'ghost', onclick: async () => { await api('/logout', 'POST').catch(() => {}); me = null; boot(); } }, 'Sign out'));
  const tabs = [['scan', 'New scan', scanTab], ['history', 'My scans', () => historyTab(false)]];
  if (me.role === 'admin') tabs.push(['all', 'All scans', () => historyTab(true)], ['users', 'Users', usersTab], ['audit', 'Audit log', auditTab]);
  const body = h('div');
  const bar = h('div', { class: 'tabs', role: 'tablist' });
  const open = (id) => { bar.querySelectorAll('button').forEach((b) => b.setAttribute('aria-selected', b.dataset.id === id)); tabs.find((t) => t[0] === id)[2](body); };
  tabs.forEach(([id, name]) => bar.append(h('button', { role: 'tab', 'data-id': id, onclick: () => open(id) }, name)));
  $app.replaceChildren(bar, body);
  open('scan');
}

function scanTab(body) {
  const url = h('input', { type: 'url', id: 'url', placeholder: 'https://example.com', required: true });
  const ok = h('input', { type: 'checkbox', id: 'ok' });
  const err = h('div', { class: 'err', hidden: true, role: 'alert' });
  const out = h('div');
  const btn = h('button', { type: 'submit' }, 'Start scan');
  const form = h('form', {
    onsubmit: async (e) => {
      e.preventDefault(); err.hidden = true; out.replaceChildren(); btn.disabled = true; btn.textContent = 'Scanning… up to a minute';
      try { out.replaceChildren(resultView(await api('/scan', 'POST', { url: url.value.trim(), authorized: ok.checked }))); }
      catch (x) { err.textContent = x.message; err.hidden = false; }
      btn.disabled = false; btn.textContent = 'Start scan';
    },
  },
  h('label', { for: 'url' }, 'Website address'), url,
  h('label', { class: 'check', for: 'ok' }, ok, h('span', {}, 'I own this website or have written permission to test it.')),
  btn, err);
  body.replaceChildren(h('div', { class: 'card' }, h('h2', {}, 'Scan a website'),
    h('p', { class: 'sub' }, 'Runs passive checks and a few safe probes mapped to OWASP Top 10:2025.'), form), out);
}

async function table(body, title, head, rows) {
  body.replaceChildren(h('div', { class: 'card' }, h('h2', {}, title),
    rows.length ? h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, head.map((x) => h('th', {}, x)))), h('tbody', {}, rows))) : h('p', { class: 'sub' }, 'Nothing here yet.')));
}

async function historyTab(all) {
  const body = $app.lastChild;
  try {
    const list = await api('/scans' + (all ? '?all=1' : ''));
    const detail = h('div');
    const rows = list.map((s) => h('tr', {},
      h('td', {}, h('button', { class: 'row-link', onclick: async () => detail.replaceChildren(resultView(await api('/scans/' + s.id))) }, s.target)),
      h('td', {}, s.score), all ? h('td', {}, s.email) : null, h('td', {}, fmt(s.created))));
    await table(body, all ? 'All scans' : 'My scans', ['Target', 'Score', all ? 'User' : null, 'Date'].filter(Boolean), rows);
    body.append(detail);
  } catch (x) { body.replaceChildren(h('div', { class: 'err' }, x.message)); }
}
async function usersTab(body) {
  const u = await api('/admin/users');
  table(body, 'Users', ['Email', 'Role', 'Created'], u.map((x) => h('tr', {}, h('td', {}, x.email), h('td', {}, x.role), h('td', {}, fmt(x.created)))));
}
async function auditTab(body) {
  const a = await api('/admin/audit');
  table(body, 'Audit log (latest 200)', ['When', 'User', 'Action', 'Detail'], a.map((x) => h('tr', {}, h('td', {}, fmt(x.created)), h('td', {}, x.email || '-'), h('td', {}, x.action), h('td', {}, x.detail || ''))));
}

async function boot() {
  try { me = await api('/me'); main(); } catch { $who.replaceChildren(); authView('login'); }
}
boot();
