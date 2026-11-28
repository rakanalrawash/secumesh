'use strict';
/* SecuMesh frontend.
   Security note: every piece of dynamic text is inserted with DOM nodes / textContent, never innerHTML,
   because scan output comes from untrusted websites. */
const $app = document.getElementById('app');
const $who = document.getElementById('who');
let me = null;

const NAMES = {
  A01: 'Access control', A02: 'Misconfiguration', A03: 'Supply chain', A04: 'Cryptography', A05: 'Injection',
  A06: 'Insecure design', A07: 'Authentication', A08: 'Data integrity', A09: 'Logging & alerting', A10: 'Error handling',
};
const STATUS = { pass: 'Pass', warn: 'Issues', fail: 'Fail', manual: 'Manual review' };
const SEV = { high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };

// ---------- helpers ----------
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
const msg = (kind) => h('div', { class: 'msg ' + kind, role: kind === 'err' ? 'alert' : 'status', hidden: true });
const show = (el, text) => { el.textContent = text; el.hidden = false; };

// ---------- password strength widget (the server enforces the same rules; this only guides the user) ----------
const RULES = [
  ['12 or more characters', (p) => p.length >= 12],
  ['A lowercase letter', (p) => /[a-z]/.test(p)],
  ['An uppercase letter', (p) => /[A-Z]/.test(p)],
  ['A number', (p) => /[0-9]/.test(p)],
  ['A symbol such as ! @ # $ -', (p) => /[^A-Za-z0-9]/.test(p)],
  ['No character three times in a row', (p) => !/(.)\1{2,}/i.test(p)],
];
function pwWidget(input, getEmail, onChange) {
  const meter = h('div', { class: 'meter' }, h('i'));
  const label = h('p', { class: 'muted small' });
  const items = [...RULES.map(([t]) => h('li', {}, t)), h('li', {}, 'Does not contain your email name or the site name')];
  const check = () => {
    const p = input.value; const local = String(getEmail() || '').split('@')[0].toLowerCase();
    const res = RULES.map(([, f]) => f(p));
    res.push(!(p && ((local.length >= 4 && p.toLowerCase().includes(local)) || /secumesh/i.test(p))));
    items.forEach((li, k) => { li.className = p ? (res[k] ? 'ok' : 'no') : ''; });
    const n = res.filter(Boolean).length; const all = n === res.length;
    const pct = p ? Math.round((n / res.length) * 80 + (Math.min(p.length, 20) / 20) * 20) : 0;
    meter.style.setProperty('--w', pct);
    meter.className = 'meter ' + (!all ? 'weak' : p.length >= 16 ? 'great' : 'good');
    label.textContent = !p ? '' : !all ? 'Not strong enough yet' : p.length >= 16 ? 'Very strong' : 'Strong';
    if (onChange) onChange(all);
    return all;
  };
  input.addEventListener('input', check);
  return { el: h('div', {}, meter, label, h('ul', { class: 'rules' }, items)), valid: check };
}

// ---------- sign in / register ----------
function authView(mode = 'login') {
  const login = mode === 'login';
  const err = msg('err');
  const email = h('input', { type: 'email', id: 'email', autocomplete: 'email', required: true });
  const pw = h('input', { type: 'password', id: 'pw', autocomplete: login ? 'current-password' : 'new-password', required: true });
  const btn = h('button', { class: 'btn', type: 'submit' }, login ? 'Sign in' : 'Create account');
  const widget = login ? null : pwWidget(pw, () => email.value, (ok) => { btn.disabled = !ok; });
  if (widget) { btn.disabled = true; email.addEventListener('input', widget.valid); }
  const form = h('form', {
    onsubmit: async (e) => {
      e.preventDefault(); btn.disabled = true; err.hidden = true;
      try {
        const r = await api(login ? '/login' : '/register', 'POST', { email: email.value, password: pw.value });
        if (r.mfa) return codeView(r.ticket);
        me = r; main();
      } catch (x) { show(err, x.message); btn.disabled = false; }
    },
  },
  h('label', { for: 'email' }, 'Email'), email,
  h('label', { for: 'pw' }, login ? 'Password' : 'Choose a strong password'), pw,
  widget ? widget.el : null,
  h('div', { class: 'row' }, btn), err);

  const demo = ['p', 'p', 'w', 'p', 'f', 'p', 'w', 'p', 'm', 'p'].map((c) => h('span', { class: c === 'm' ? '' : c }));
  $app.replaceChildren(h('section', { class: 'hero' },
    h('div', {},
      h('h1', {}, 'Check any website against the OWASP Top 10:2025'),
      h('p', { class: 'lead' }, 'Enter an address and get a score, a result for each category from A01 to A10, and a plain explanation of every finding.'),
      h('div', { class: 'preview', 'aria-hidden': 'true' }, demo)),
    h('div', { class: 'card' },
      h('h2', {}, login ? 'Sign in' : 'Create your account'),
      h('p', { class: 'muted' }, login ? 'Use your SecuMesh account to run scans.' : 'Anyone can register and scan sites they are allowed to test.'),
      form,
      h('p', { class: 'muted small' }, login ? 'New here? ' : 'Already registered? ',
        h('button', { class: 'link', type: 'button', onclick: () => authView(login ? 'register' : 'login') }, login ? 'Create an account' : 'Sign in')))));
}

// second step of sign-in for accounts that turned on two-factor authentication
function codeView(ticket) {
  const err = msg('err');
  const code = h('input', { type: 'text', id: 'code', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: '8', required: true, placeholder: '123456' });
  const btn = h('button', { class: 'btn', type: 'submit' }, 'Verify');
  $app.replaceChildren(h('section', { class: 'hero' }, h('div', { class: 'card' },
    h('h2', {}, 'Two-factor authentication'),
    h('p', { class: 'muted' }, 'Enter the 6-digit code from your authenticator app.'),
    h('form', {
      onsubmit: async (e) => {
        e.preventDefault(); btn.disabled = true; err.hidden = true;
        try { me = await api('/login/2fa', 'POST', { ticket, code: code.value }); main(); }
        catch (x) { show(err, x.message); btn.disabled = false; if (x.status === 429 || /expired|again/i.test(x.message)) setTimeout(() => authView('login'), 1800); }
      },
    }, h('label', { for: 'code' }, 'Code'), code, h('div', { class: 'row' }, btn), err),
    h('p', { class: 'muted small' }, h('button', { class: 'link', type: 'button', onclick: () => authView('login') }, 'Back to sign in')))));
  code.focus();
}

// ---------- scan result ----------
function resultView(r) {
  let filter = null;
  const band = r.score >= 80 ? '' : r.score >= 50 ? 'mid' : 'low';
  const ring = h('div', { class: 'ring ' + band, role: 'img', 'aria-label': 'Score ' + r.score + ' out of 100' }, h('span', { class: 'n' }, r.score));
  ring.style.setProperty('--p', r.score); // CSSOM is allowed by the CSP, inline style attributes are not

  const counts = { high: 0, medium: 0, low: 0, info: 0 };
  r.findings.forEach((f) => counts[f.sev]++);
  const chips = ['high', 'medium', 'low', 'info'].filter((k) => counts[k]).map((k) => h('span', { class: 'chip ' + k }, counts[k] + ' ' + SEV[k]));

  const list = h('div');
  const draw = () => {
    const items = r.findings.filter((f) => !filter || f.cat === filter);
    list.replaceChildren(...(items.length ? items.map((f) => h('div', { class: 'f ' + f.sev },
      h('div', { class: 'meta' }, f.cat + ' ' + NAMES[f.cat] + ' · ' + SEV[f.sev]),
      h('h3', {}, f.title), h('p', {}, f.detail)))
      : [h('p', { class: 'muted' }, filter ? 'No findings in ' + filter + '.' : 'No findings. Nice.')]));
  };
  const grid = h('div', { class: 'mesh' }, r.categories.map((c) =>
    h('button', {
      type: 'button', class: 'tile ' + c.status, 'data-id': c.id, 'aria-pressed': 'false',
      onclick: () => { filter = filter === c.id ? null : c.id; grid.querySelectorAll('.tile').forEach((t) => t.setAttribute('aria-pressed', String(t.dataset.id === filter))); draw(); },
    }, h('b', {}, c.id), h('span', { class: 'nm' }, NAMES[c.id]), h('span', { class: 'st' }, STATUS[c.status] + (c.count ? ' (' + c.count + ')' : '')))));
  draw();

  return h('div', { class: 'card' },
    h('div', { class: 'head' }, ring,
      h('div', { class: 'info' },
        h('h2', {}, 'Security score'),
        h('p', { class: 'muted' }, r.target),
        h('p', { class: 'muted small' }, (r.durationMs / 1000).toFixed(1) + ' s · ' + new Date(r.scannedAt).toLocaleString()),
        h('div', { class: 'chips' }, chips.length ? chips : h('span', { class: 'chip' }, 'No issues')))),
    grid,
    h('p', { class: 'muted small hint' }, 'Tap a category to filter the findings. A09 cannot be tested from outside and needs a manual review.'),
    list);
}

// ---------- tabs ----------
function main() {
  $who.replaceChildren(
    h('span', {}, me.email),
    h('span', { class: 'badge ' + me.role }, me.role === 'admin' ? 'Security Admin' : 'User'),
    h('button', { class: 'btn ghost', type: 'button', onclick: async () => { await api('/logout', 'POST').catch(() => {}); me = null; boot(); } }, 'Sign out'));

  const tabs = [['scan', 'New scan', scanTab], ['history', 'My scans', (b) => historyTab(b, false)]];
  if (me.role === 'admin') tabs.push(['all', 'All scans', (b) => historyTab(b, true)], ['users', 'Users', usersTab], ['audit', 'Audit log', auditTab]);
  tabs.push(['account', 'Account', accountTab]);

  const body = h('div');
  const bar = h('div', { class: 'seg', role: 'tablist' });
  const open = (id) => {
    bar.querySelectorAll('button').forEach((b) => b.setAttribute('aria-selected', String(b.dataset.id === id)));
    body.replaceChildren(h('p', { class: 'muted' }, 'Loading…'));
    Promise.resolve(tabs.find((t) => t[0] === id)[2](body)).catch((x) => body.replaceChildren(h('div', { class: 'msg err' }, x.message)));
  };
  tabs.forEach(([id, name]) => bar.append(h('button', { type: 'button', role: 'tab', 'data-id': id, onclick: () => open(id) }, name)));
  $app.replaceChildren(bar, body);
  open('scan');
}

function scanTab(body) {
  const url = h('input', { type: 'url', id: 'url', placeholder: 'https://example.com', required: true, autocomplete: 'off' });
  const ok = h('input', { type: 'checkbox', id: 'ok' });
  const err = msg('err');
  const out = h('div');
  const btn = h('button', { class: 'btn', type: 'submit' }, 'Start scan');
  const form = h('form', {
    onsubmit: async (e) => {
      e.preventDefault(); err.hidden = true; out.replaceChildren(); btn.disabled = true; btn.textContent = 'Scanning… up to a minute';
      try { out.replaceChildren(resultView(await api('/scan', 'POST', { url: url.value.trim(), authorized: ok.checked }))); }
      catch (x) { show(err, x.message); }
      btn.disabled = false; btn.textContent = 'Start scan';
    },
  },
  h('label', { for: 'url' }, 'Website address'), url,
  h('label', { class: 'check', for: 'ok' }, ok, h('span', {}, 'I own this website or have written permission to test it.')),
  btn, err);
  body.replaceChildren(
    h('div', { class: 'card' }, h('h2', {}, 'Scan a website'),
      h('p', { class: 'muted' }, 'Passive checks and a few safe probes, mapped to the OWASP Top 10:2025.'), form), out);
}

function tableCard(title, head, rows) {
  return h('div', { class: 'card' }, h('h2', {}, title),
    rows.length ? h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, head.map((x) => h('th', {}, x)))), h('tbody', {}, rows)))
      : h('p', { class: 'muted' }, 'Nothing here yet.'));
}

async function historyTab(body, all) {
  const list = await api('/scans' + (all ? '?all=1' : ''));
  const detail = h('div');
  const rows = list.map((s) => h('tr', {},
    h('td', {}, h('button', {
      class: 'link', type: 'button',
      onclick: async () => { detail.replaceChildren(resultView(await api('/scans/' + s.id))); detail.scrollIntoView({ behavior: 'smooth', block: 'start' }); },
    }, s.target)),
    h('td', {}, s.score), all ? h('td', {}, s.email) : null, h('td', {}, fmt(s.created))));
  body.replaceChildren(tableCard(all ? 'All scans' : 'My scans', ['Target', 'Score', all ? 'User' : null, 'Date'].filter(Boolean), rows), detail);
}
async function usersTab(body) {
  const u = await api('/admin/users');
  body.replaceChildren(tableCard('Users', ['Email', 'Role', '2FA', 'Created'], u.map((x) => h('tr', {}, h('td', {}, x.email), h('td', {}, x.role), h('td', {}, x.mfa ? 'On' : 'Off'), h('td', {}, fmt(x.created))))));
}
const ALERT_NAMES = { login_failed: 'failed logins', lockout: 'lockouts', scan_blocked_self: 'blocked scans of SecuMesh', '2fa_failed': 'wrong 2FA codes', password_change_failed: 'failed password changes', '2fa_disable_failed': 'failed 2FA removals' };
async function auditTab(body) {
  const [a, al] = await Promise.all([api('/admin/audit'), api('/admin/alerts')]);
  const alerts = h('div', { class: 'card' }, h('h2', {}, 'Security alerts (last 24 hours)'),
    al.length ? h('div', { class: 'chips' }, al.map((x) => h('span', { class: 'chip ' + (x.action === 'lockout' || x.action === '2fa_failed' ? 'high' : 'medium') }, x.n + ' ' + (ALERT_NAMES[x.action] || x.action))))
      : h('p', { class: 'muted' }, 'No suspicious events.'));
  body.replaceChildren(alerts, tableCard('Audit log (latest 200)', ['When', 'User', 'Action', 'Detail'],
    a.map((x) => h('tr', {}, h('td', {}, fmt(x.created)), h('td', {}, x.email || '-'), h('td', {}, x.action), h('td', {}, x.detail || '')))));
}

async function accountTab(body) {
  me = await api('/me');
  const cur = h('input', { type: 'password', id: 'cur', autocomplete: 'current-password', required: true });
  const nw = h('input', { type: 'password', id: 'nw', autocomplete: 'new-password', required: true });
  const nw2 = h('input', { type: 'password', id: 'nw2', autocomplete: 'new-password', required: true });
  const err = msg('err'), ok = msg('ok');
  const btn = h('button', { class: 'btn', type: 'submit' }, 'Change password');
  btn.disabled = true;
  const widget = pwWidget(nw, () => me.email, (valid) => { btn.disabled = !valid; });
  const form = h('form', {
    class: 'pw',
    onsubmit: async (e) => {
      e.preventDefault(); err.hidden = true; ok.hidden = true;
      if (nw.value !== nw2.value) return show(err, 'The new passwords do not match');
      btn.disabled = true;
      try { await api('/password', 'POST', { current: cur.value, next: nw.value }); form.reset(); widget.valid(); show(ok, 'Password changed. Your other sessions were signed out.'); }
      catch (x) { show(err, x.message); btn.disabled = false; }
    },
  },
  h('label', { for: 'cur' }, 'Current password'), cur,
  h('label', { for: 'nw' }, 'New password'), nw, widget.el,
  h('label', { for: 'nw2' }, 'Repeat new password'), nw2,
  h('div', { class: 'row' }, btn), err, ok);
  body.replaceChildren(
    h('div', { class: 'card' }, h('h2', {}, 'Password'), h('p', { class: 'muted' }, 'Signed in as ' + me.email + '.'), form),
    twoFaCard());
}

function twoFaCard() {
  const card = h('div', { class: 'card' }, h('h2', {}, 'Two-factor authentication'));
  const err = msg('err'), ok = msg('ok');
  if (!me.mfaAvailable) {
    card.append(h('p', { class: 'muted' }, 'Not available on this server yet. The server owner must set the APP_KEY setting.'));
    return card;
  }
  if (me.mfa) {
    const pw = h('input', { type: 'password', id: 'dpw', autocomplete: 'current-password', required: true });
    const code = h('input', { type: 'text', id: 'dcode', inputmode: 'numeric', maxlength: '8', required: true, placeholder: '123456' });
    card.append(h('p', { class: 'muted' }, 'Two-factor authentication is ON. Sign-in needs your password and a code from your authenticator app.'),
      h('form', {
        class: 'pw',
        onsubmit: async (e) => {
          e.preventDefault(); err.hidden = true;
          try { await api('/2fa/disable', 'POST', { password: pw.value, code: code.value }); me = await api('/me'); card.replaceWith(twoFaCard()); }
          catch (x) { show(err, x.message); }
        },
      }, h('label', { for: 'dpw' }, 'Password'), pw, h('label', { for: 'dcode' }, 'Current code'), code,
      h('div', { class: 'row' }, h('button', { class: 'btn ghost-dark', type: 'submit' }, 'Turn off 2FA')), err));
    return card;
  }
  const start = h('button', { class: 'btn', type: 'button' }, 'Set up 2FA');
  if (me.role === 'admin') card.append(h('div', { class: 'msg warn' }, 'Security Admin accounts should turn on two-factor authentication.'));
  card.append(h('p', { class: 'muted' }, 'Add a second step to sign-in using an authenticator app such as Google Authenticator, Microsoft Authenticator or Authy.'), h('div', { class: 'row' }, start), err, ok);
  start.addEventListener('click', async () => {
    err.hidden = true; start.disabled = true;
    try {
      const r = await api('/2fa/setup', 'POST', {});
      const code = h('input', { type: 'text', id: 'ecode', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: '8', required: true, placeholder: '123456' });
      const form = h('form', {
        class: 'pw',
        onsubmit: async (e) => {
          e.preventDefault(); err.hidden = true;
          try { await api('/2fa/enable', 'POST', { code: code.value }); me = await api('/me'); card.replaceWith(twoFaCard()); }
          catch (x) { show(err, x.message); }
        },
      },
      h('p', {}, '1. In your authenticator app choose "Add account", then "Enter a setup key".'),
      h('p', {}, '2. Account name: SecuMesh. Paste this key:'),
      h('div', { class: 'secret' }, r.secret),
      h('p', {}, '3. Type the 6-digit code the app shows:'),
      h('label', { for: 'ecode' }, 'Code'), code,
      h('div', { class: 'row' }, h('button', { class: 'btn', type: 'submit' }, 'Turn on 2FA')));
      start.replaceWith(form);
    } catch (x) { show(err, x.message); start.disabled = false; }
  });
  return card;
}

async function boot() {
  try { me = await api('/me'); main(); } catch { $who.replaceChildren(); authView('login'); }
}
boot();
