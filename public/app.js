'use strict';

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
  for (const c of kids.flat()) {
    if (c != null) el.append(c.nodeType ? c : document.createTextNode(String(c)));
  }
  return el;
};

function safeUrl(raw) {
  try {
    const parsed = new URL(String(raw || '').trim());
    return parsed.protocol === 'https:' || parsed.protocol === 'http:' ? parsed.href : '';
  } catch {
    return '';
  }
}

async function api(path, method = 'GET', body) {
  const r = await fetch('/api' + path, {
    method,
    credentials: 'same-origin',
    headers: { 'content-type': 'application/json', 'x-secumesh': '1' },
    body: body ? JSON.stringify(body) : undefined,
  });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(data.error || 'Request failed'), { status: r.status });
  return data;
}

const fmt = (ms) => new Date(ms).toLocaleString();

function authView(mode = 'login') {
  const err = h('div', { class: 'err', hidden: true, role: 'alert' });
  const email = h('input', { type: 'email', id: 'email', autocomplete: 'email', required: true });
  const pw = h('input', {
    type: 'password',
    id: 'pw',
    autocomplete: mode === 'login' ? 'current-password' : 'new-password',
    required: true,
  });
  const btn = h('button', { type: 'submit' }, mode === 'login' ? 'Sign in' : 'Create account');

  const form = h('form', {
    onsubmit: async (e) => {
      e.preventDefault();
      btn.disabled = true;
      err.hidden = true;
      try {
        me = await api(mode === 'login' ? '/login' : '/register', 'POST', {
          email: email.value.trim(),
          password: pw.value,
        });
        main();
      } catch (x) {
        err.textContent = x.message;
        err.hidden = false;
        btn.disabled = false;
      }
    },
  },
    h('label', { for: 'email' }, 'Email'),
    email,
    h('label', { for: 'pw' }, mode === 'login' ? 'Password' : 'Password (at least 10 characters)'),
    pw,
    h('div', { style: 'margin-top:18px' }, btn),
    err
  );

  $app.replaceChildren(
    h('div', { class: 'auth-wrap' },
      h('div', { class: 'card' },
        h('h1', {}, 'Check a website against the OWASP Top 10:2025'),
        h('p', { class: 'sub' }, mode === 'login' ? 'Sign in to run scans.' : 'Create an account to run scans.'),
        form,
        h('p', { class: 'sub', style: 'margin-top:18px;margin-bottom:0' },
          mode === 'login' ? 'New here? ' : 'Already have an account? ',
          h('button', {
            class: 'row-link',
            type: 'button',
            onclick: () => authView(mode === 'login' ? 'register' : 'login'),
          }, mode === 'login' ? 'Create an account' : 'Sign in'))
      )
    )
  );
}

function resultView(r) {
  const score = Number(r.score) || 0;
  const color = score >= 80 ? 'var(--pass)' : score >= 50 ? 'var(--warn)' : 'var(--fail)';
  const label = { pass: 'Pass', warn: 'Issues', fail: 'Fail', manual: 'Manual' };
  const sevText = { high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
  const categories = Array.isArray(r.categories) ? r.categories : [];
  const findings = Array.isArray(r.findings) ? r.findings : [];

  return h('div', { class: 'card' },
    h('div', { class: 'score-top' },
      h('div', { class: 'score' },
        h('span', { class: 'n', style: 'color:' + color }, String(score)),
        h('div', {},
          h('h2', { style: 'margin:0' }, 'Security score out of 100'),
          h('small', {}, String(r.target || '') + ' · ' + ((Number(r.durationMs) || 0) / 1000).toFixed(1) + 's')
        )
      ),
      h('span', { class: 'pill' }, r.httpStatus ? 'Status ' + String(r.httpStatus) : 'Scan Complete')
    ),
    h('div', { class: 'mesh', role: 'list' },
      categories.map((c) => {
        const st = ['pass', 'warn', 'fail', 'manual'].includes(c.status) ? c.status : 'manual';
        return h('div', { class: 'tile ' + st, role: 'listitem', title: c.name },
          h('b', {}, c.id),
          h('span', { class: 't-name' }, c.name),
          h('span', { class: 't-st' }, (label[st] || st) + (c.count ? ' (' + c.count + ')' : ''))
        );
      })
    ),
    h('p', { class: 'sub' }, 'A09 (logging and alerting) cannot be tested from outside and needs a manual review.'),
    findings.length
      ? findings.map((f) => {
          const sev = ['high', 'medium', 'low', 'info'].includes(f.sev) ? f.sev : 'info';
          const catName = (categories.find((c) => c.id === f.cat) || {}).name || '';
          return h('div', { class: 'f ' + sev },
            h('div', { class: 'meta' }, [f.cat, catName, sevText[sev]].filter(Boolean).join(' · ')),
            h('h3', {}, f.title),
            h('p', {}, f.detail)
          );
        })
      : h('div', { class: 'empty-ok' }, 'No findings. Nice.')
  );
}

function main() {
  $who.replaceChildren(
    h('span', {}, me.email),
    h('span', { class: 'badge ' + (me.role === 'admin' ? 'admin' : 'user') }, me.role === 'admin' ? 'Security Admin' : 'User'),
    h('button', {
      class: 'ghost',
      type: 'button',
      onclick: async () => {
        await api('/logout', 'POST').catch(() => {});
        me = null;
        boot();
      },
    }, 'Sign out')
  );

  const tabs = [
    ['scan', 'New scan', scanTab],
    ['history', 'My scans', () => historyTab(false)],
  ];
  if (me.role === 'admin') {
    tabs.push(
      ['all', 'All scans', () => historyTab(true)],
      ['users', 'Users', usersTab],
      ['audit', 'Audit log', auditTab]
    );
  }

  const body = h('div');
  const bar = h('div', { class: 'tabs', role: 'tablist' });
  const open = (id) => {
    bar.querySelectorAll('button').forEach((b) => b.setAttribute('aria-selected', String(b.dataset.id === id)));
    tabs.find((t) => t[0] === id)[2](body);
  };
  tabs.forEach(([id, name]) => {
    bar.append(h('button', { type: 'button', role: 'tab', 'data-id': id, onclick: () => open(id) }, name));
  });

  const hero = h('div', { class: 'hero-strip' },
    h('div', {},
      h('h1', {}, 'SecuMesh Security Console'),
      h('p', {}, 'Automated passive analysis and safe probes mapped to OWASP Top 10:2025.')
    ),
    h('span', { class: 'hero-chip' }, 'OWASP Top 10:2025')
  );

  $app.replaceChildren(hero, bar, body);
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
      e.preventDefault();
      err.hidden = true;
      out.replaceChildren();
      const normalized = safeUrl(url.value);
      if (!normalized) {
        err.textContent = 'Please enter a valid http:// or https:// URL.';
        err.hidden = false;
        return;
      }
      btn.disabled = true;
      btn.textContent = 'Scanning… up to a minute';
      try {
        const res = await api('/scan', 'POST', { url: normalized, authorized: ok.checked });
        out.replaceChildren(resultView(res));
      } catch (x) {
        err.textContent = x.message;
        err.hidden = false;
      } finally {
        btn.disabled = false;
        btn.textContent = 'Start scan';
      }
    },
  },
    h('label', { for: 'url' }, 'Website address'),
    url,
    h('label', { class: 'check', for: 'ok' },
      ok,
      h('span', {}, 'I own this website or have written permission to test it.')
    ),
    btn,
    err
  );

  body.replaceChildren(
    h('div', { class: 'card' },
      h('h2', {}, 'Scan a website'),
      h('p', { class: 'sub' }, 'Runs passive checks and a few safe probes mapped to OWASP Top 10:2025.'),
      form
    ),
    out
  );
}

function table(body, title, head, rows) {
  body.replaceChildren(
    h('div', { class: 'card' },
      h('h2', {}, title),
      rows.length
        ? h('div', { class: 'scroll' },
            h('table', {},
              h('thead', {}, h('tr', {}, head.map((x) => h('th', {}, x)))),
              h('tbody', {}, rows)
            )
          )
        : h('p', { class: 'sub', style: 'margin-bottom:0' }, 'Nothing here yet.')
    )
  );
}

async function historyTab(all) {
  try {
    const list = await api('/scans' + (all ? '?all=1' : ''));
    const detail = h('div');
    const rows = list.map((s) => h('tr', {},
      h('td', {}, h('button', {
        class: 'row-link',
        type: 'button',
        onclick: async () => {
          detail.replaceChildren(h('div', { class: 'card' }, h('p', { class: 'sub', style: 'margin:0' }, 'Loading scan…')));
          try {
            detail.replaceChildren(resultView(await api('/scans/' + encodeURIComponent(s.id))));
          } catch (x) {
            detail.replaceChildren(h('div', { class: 'err' }, x.message));
          }
        },
      }, s.target)),
      h('td', {}, String(s.score ?? '')),
      all ? h('td', {}, s.email) : null,
      h('td', {}, fmt(s.created))
    ));
    table($app.lastChild, all ? 'All scans' : 'My scans', ['Target', 'Score', all ? 'User' : null, 'Date'].filter(Boolean), rows);
    $app.lastChild.append(detail);
  } catch (x) {
    $app.lastChild.replaceChildren(h('div', { class: 'err' }, x.message));
  }
}

async function usersTab(body) {
  try {
    const u = await api('/admin/users');
    table(body, 'Users', ['Email', 'Role', 'Created'],
      u.map((x) => h('tr', {}, h('td', {}, x.email), h('td', {}, x.role), h('td', {}, fmt(x.created))))
    );
  } catch (x) {
    body.replaceChildren(h('div', { class: 'err' }, x.message));
  }
}

async function auditTab(body) {
  try {
    const a = await api('/admin/audit');
    table(body, 'Audit log (latest 200)', ['When', 'User', 'Action', 'Detail'],
      a.map((x) => h('tr', {}, h('td', {}, fmt(x.created)), h('td', {}, x.email || '-'), h('td', {}, x.action), h('td', {}, x.detail || '')))
    );
  } catch (x) {
    body.replaceChildren(h('div', { class: 'err' }, x.message));
  }
}

async function boot() {
  try {
    me = await api('/me');
    main();
  } catch {
    $who.replaceChildren();
    authView('login');
  }
}

boot();