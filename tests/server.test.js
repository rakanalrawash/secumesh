// Runs the REAL server.js against small stand-in libraries (tests/fakes) and sends it fake requests,
// so the access-control, brute-force, 2FA, SSRF and error-handling logic can be tested without a network or npm install.
const path = require('path'); const Module = require('module');
const FAKES = ['express', 'helmet', 'express-rate-limit', 'better-sqlite3', 'bcryptjs'];
const resolve = Module._resolveFilename;
Module._resolveFilename = function (request, ...rest) { return resolve.call(this, FAKES.includes(request) ? path.join(__dirname, 'fakes', request) : request, ...rest); };
process.env.NODE_ENV = 'production'; process.env.DB_PATH = ':memory:'; process.env.APP_KEY = 'test-app-key';
process.env.ADMIN_SEED = 'dema@gmail.com:Dm-Mesh#6034w'; process.env.RENDER_EXTERNAL_HOSTNAME = 'secumesh.test';
const assert = require('assert');
const root = path.join(__dirname, '..');
const express = require(path.join(__dirname, 'fakes', 'express')); let appRef;
const origFactory = express; // capture the app created by server.js
require.cache[require.resolve(path.join(__dirname, 'fakes', 'express'))].exports = Object.assign((...a) => (appRef = origFactory(...a)), origFactory);
const { db } = require(root + '/server.js'); const app = appRef;
const totp = require(root + '/totp.js');

const jar = {}; // cookie jars per user label
async function call(method, url, { body, user, headers = {}, ip = '9.9.9.9', csrf = true, query = {} } = {}) {
  const h = Object.fromEntries(Object.entries({ host: 'secumesh.test', ...(csrf ? { 'x-secumesh': '1' } : {}), ...headers }).map(([k, v]) => [k.toLowerCase(), v]));
  if (user && jar[user]) h.cookie = jar[user];
  const req = { method, url, path: url, headers: h, body, ip, hostname: 'secumesh.test', query, params: {}, get: (n) => h[n.toLowerCase()] };
  const out = { status: 200, body: undefined, cookies: [], headers: {}, done: false };
  let finish; const finished = new Promise((r) => { finish = r; });
  const end = (b) => { out.body = b; out.done = true; finish(); return res; };
  const res = { status(n) { out.status = n; return res; }, json: end, send: end, set(k, v) { out.headers[k] = v; return res; },
    setHeader(k, v) { out.headers[k] = v; }, type() { return res; }, headersSent: false,
    cookie(n, v, o) { out.cookies.push({ n, v, o }); }, clearCookie() {} };
  const chain = [];
  for (const s of app.seq) {
    if (s.kind === 'use') { if (!s.path || url.startsWith(s.path)) chain.push(...s.fns); }
    else if (s.kind === method) {
      const m = s.path.includes(':id') ? url.match(new RegExp('^' + s.path.replace(':id', '([^/]+)') + '$')) : url === s.path ? [] : null;
      if (m) { if (m[1]) req.params.id = m[1]; chain.push(...s.fns); }
    }
  }
  const normal = chain.filter((f) => f.length !== 4), errs = chain.filter((f) => f.length === 4);
  let i = 0;
  const next = (err) => {
    if (out.done) return;
    if (err) { if (errs[0]) errs[0](err, req, res, () => finish()); else finish(); return; }
    const f = normal[i++]; if (!f) { finish(); return; }
    try { const r = f(req, res, next); if (r && r.catch) r.catch(next); } catch (e) { next(e); }
  };
  next();
  await finished;
  if (user && out.cookies.length) jar[user] = out.cookies[out.cookies.length - 1].n + '=' + out.cookies[out.cookies.length - 1].v;
  return out;
}
const t = (name) => console.log('PASS', name);
(async () => {
  // ---- registration needs a strong password ----
  let r = await call('POST', '/api/register', { body: { email: 'ali@mail.com', password: 'short1!' } });
  assert.strictEqual(r.status, 400); t('register rejects a short password: ' + r.body.error);
  r = await call('POST', '/api/register', { body: { email: 'ali@mail.com', password: 'alllowercaseletters' } });
  assert.strictEqual(r.status, 400); t('register rejects no upper/digit/symbol: ' + r.body.error);
  r = await call('POST', '/api/register', { body: { email: 'ali@mail.com', password: 'Password2026!x' } });
  assert.strictEqual(r.status, 400); t('register rejects a common password with a suffix: ' + r.body.error);
  r = await call('POST', '/api/register', { body: { email: 'ali@mail.com', password: { $ne: 1 } } });
  assert.strictEqual(r.status, 400); t('register rejects a non-string password (type confusion)');
  r = await call('POST', '/api/register', { user: 'ali', body: { email: 'Ali@Mail.com', password: 'Tr0ub4dor&3-Horse' } });
  assert.strictEqual(r.status, 200); assert.strictEqual(r.body.role, 'user'); t('register accepts a strong password, role is always "user"');
  const c = r.cookies[0]; assert.ok(c.n.startsWith('__Host-') && c.o.httpOnly && c.o.secure && c.o.sameSite === 'strict' && c.o.path === '/'); t('session cookie: __Host-, HttpOnly, Secure, SameSite=Strict');
  r = await call('POST', '/api/register', { body: { email: 'ali@mail.com', password: 'Tr0ub4dor&3-Horse' } });
  assert.strictEqual(r.status, 409); t('duplicate email rejected');
  r = await call('POST', '/api/register', { body: { email: 'evil@mail.com', password: 'Tr0ub4dor&3-Horse', role: 'admin' } });
  assert.strictEqual(r.body.role, 'user'); t('cannot register as admin by sending role=admin');

  // ---- CSRF / cross-site ----
  r = await call('POST', '/api/login', { csrf: false, body: { email: 'a@b.com', password: 'x' } }); assert.strictEqual(r.status, 403); t('missing CSRF header blocked');
  r = await call('POST', '/api/login', { headers: { origin: 'https://evil.example' }, body: {} }); assert.strictEqual(r.status, 403); t('foreign Origin blocked');
  r = await call('POST', '/api/login', { headers: { 'sec-fetch-site': 'cross-site' }, body: {} }); assert.strictEqual(r.status, 403); t('Sec-Fetch-Site: cross-site blocked');
  r = await call('POST', '/api/login', { headers: { origin: 'https://secumesh.test' }, body: { email: 'zz@zz.com', password: 'x' } }); assert.strictEqual(r.status, 401); t('same-origin request passes the CSRF layer');

  // ---- brute force ----
  const codes = []; for (let i = 0; i < 7; i++) codes.push((await call('POST', '/api/login', { ip: '5.5.5.5', body: { email: 'ali@mail.com', password: 'Wrong-pass-1!' + i } })).status);
  assert.deepStrictEqual(codes, [401, 401, 401, 401, 401, 429, 429]); t('5 wrong passwords, then locked: ' + codes.join(','));
  r = await call('POST', '/api/login', { user: 'ali2', ip: '6.6.6.6', body: { email: 'ali@mail.com', password: 'Tr0ub4dor&3-Horse' } });
  assert.strictEqual(r.status, 200); t('the real owner on another IP is NOT locked out by the attacker');
  r = await call('POST', '/api/login', { ip: '7.7.7.7', body: { email: 'ali@mail.com', password: 'a'.repeat(200) } }); assert.strictEqual(r.status, 401); t('over-long password is a normal failure, no crash');

  // ---- roles ----
  r = await call('POST', '/api/login', { user: 'admin', ip: '8.8.8.8', body: { email: 'dema@gmail.com', password: 'Dm-Mesh#6034w' } });
  assert.strictEqual(r.status, 200); assert.strictEqual(r.body.role, 'admin'); t('seeded admin signs in');
  r = await call('GET', '/api/admin/users', { user: 'ali' }); assert.strictEqual(r.status, 403); t('normal user cannot list users');
  r = await call('GET', '/api/admin/audit', { user: 'ali' }); assert.strictEqual(r.status, 403); t('normal user cannot read the audit log');
  r = await call('GET', '/api/admin/users'); assert.strictEqual(r.status, 401); t('no session: 401');
  r = await call('GET', '/api/admin/users', { user: 'admin' }); assert.strictEqual(r.status, 200); assert.ok(!JSON.stringify(r.body).includes('hash')); t('admin lists users, password hashes are not exposed');

  // ---- scanning rules ----
  r = await call('POST', '/api/scan', { user: 'ali', body: { url: 'https://secumesh.test/', authorized: true } });
  assert.strictEqual(r.status, 403); t('normal user cannot scan SecuMesh itself');
  r = await call('POST', '/api/scan', { user: 'ali', body: { url: 'https://www.SecuMesh.test./x', authorized: true } });
  assert.strictEqual(r.status, 403); t('...even with www, uppercase or a trailing dot');
  r = await call('POST', '/api/scan', { user: 'ali', body: { url: 'http://127.0.0.1/', authorized: true } }); assert.strictEqual(r.status, 400); t('internal address 127.0.0.1 blocked (SSRF)');
  r = await call('POST', '/api/scan', { user: 'ali', body: { url: 'http://169.254.169.254/latest/meta-data', authorized: true } }); assert.strictEqual(r.status, 400); t('cloud metadata address blocked (SSRF)');
  r = await call('POST', '/api/scan', { user: 'ali', body: { url: 'http://[::1]/', authorized: true } }); assert.strictEqual(r.status, 400); t('IPv6 loopback blocked (SSRF)');
  r = await call('POST', '/api/scan', { user: 'ali', body: { url: 'http://user:pass@example.com/', authorized: true } }); assert.strictEqual(r.status, 400); t('URL with embedded credentials rejected');
  r = await call('POST', '/api/scan', { user: 'ali', body: { url: 'file:///etc/passwd', authorized: true } }); assert.strictEqual(r.status, 400); t('file:// rejected');
  r = await call('POST', '/api/scan', { user: 'ali', body: { url: 'https://example.com', authorized: false } }); assert.strictEqual(r.status, 400); t('scan needs the authorisation checkbox');
  r = await call('POST', '/api/scan', { user: 'admin', body: { url: 'http://127.0.0.1/', authorized: true } }); assert.strictEqual(r.status, 400); t('even admins cannot scan internal addresses');
  const blocked = db.prepare("select count(*) c from audit where action='scan_blocked_self'").get().c; assert.ok(blocked >= 2); t('blocked self-scans are in the audit log (' + blocked + ')');

  // ---- object-level access (IDOR) ----
  const aliId = db.prepare('select id from users where email=?').get('ali@mail.com').id;
  const sid = db.prepare('insert into scans(user_id,target,score,result,created) values(?,?,?,?,?)').run(aliId, 'https://x.test', 90, JSON.stringify({ score: 90, findings: [] }), Date.now()).lastInsertRowid;
  r = await call('GET', '/api/scans/' + sid, { user: 'ali' }); assert.strictEqual(r.status, 200); t('owner reads own scan');
  r = await call('POST', '/api/register', { user: 'bob', body: { email: 'bob@mail.com', password: 'Qx9!mP2$vLw-Zt' } });
  r = await call('GET', '/api/scans/' + sid, { user: 'bob' }); assert.strictEqual(r.status, 404); t('another user cannot read it (IDOR blocked)');
  r = await call('GET', '/api/scans/' + sid, { user: 'admin' }); assert.strictEqual(r.status, 200); t('admin can read it');
  r = await call('GET', '/api/scans', { user: 'bob' }); assert.strictEqual(r.body.length, 0); t('bob history does not list ali scans');

  // ---- audit log hygiene ----
  await call('POST', '/api/login', { ip: '4.4.4.4', body: { email: 'x@y.com\nFAKE ENTRY: login ok', password: 'x' } });
  const row = db.prepare("select detail from audit where action='login_failed' order by id desc limit 1").get();
  assert.ok(!/[\n\r]/.test(row.detail)); t('line breaks in input cannot forge audit entries');

  // ---- password change ----
  r = await call('POST', '/api/password', { user: 'bob', body: { current: 'Qx9!mP2$vLw-Zt', next: 'weak' } }); assert.strictEqual(r.status, 400); t('change to a weak password rejected');
  r = await call('POST', '/api/password', { user: 'bob', body: { current: 'wrong', next: 'Nu7#kR4&wQe-Lp' } }); assert.strictEqual(r.status, 401); t('wrong current password rejected');
  r = await call('POST', '/api/password', { user: 'bob', body: { current: 'Qx9!mP2$vLw-Zt', next: 'Nu7#kR4&wQe-Lp' } }); assert.strictEqual(r.status, 200); t('password change works');

  // ---- two-factor authentication ----
  r = await call('POST', '/api/2fa/setup', { user: 'bob', body: {} }); assert.strictEqual(r.status, 200); const secret = r.body.secret; assert.ok(r.body.uri.startsWith('otpauth://totp/')); t('2FA setup returns a secret and otpauth URI');
  assert.ok(!db.prepare('select totp_secret from users where email=?').get('bob@mail.com').totp_secret.includes(secret)); t('2FA secret is stored encrypted, not in clear');
  r = await call('POST', '/api/2fa/enable', { user: 'bob', body: { code: '000000' } }); assert.strictEqual(r.status, 401); t('2FA enable rejects a wrong code');
  const key = totp.b32decode(secret), step = Math.floor(Date.now() / 30000);
  r = await call('POST', '/api/2fa/enable', { user: 'bob', body: { code: totp.hotp(key, step) } }); assert.strictEqual(r.status, 200); t('2FA enabled with a correct code');
  r = await call('POST', '/api/login', { user: 'bob2', ip: '3.3.3.3', body: { email: 'bob@mail.com', password: 'Nu7#kR4&wQe-Lp' } });
  assert.strictEqual(r.body.mfa, true); assert.ok(r.body.ticket && !r.cookies.length); t('with 2FA on, the password alone gives NO session, only a ticket');
  const ticket = r.body.ticket;
  r = await call('GET', '/api/me', { user: 'bob2' }); assert.strictEqual(r.status, 401); t('ticket is not a session');
  r = await call('POST', '/api/login/2fa', { user: 'bob2', ip: '3.3.3.3', body: { ticket, code: '123456' } }); assert.strictEqual(r.status, 401); t('wrong 2FA code rejected');
  r = await call('POST', '/api/login/2fa', { user: 'bob2', ip: '3.3.3.3', body: { ticket, code: totp.hotp(key, step) } }); assert.strictEqual(r.status, 401); t('replaying the code used at setup is rejected');
  r = await call('POST', '/api/login/2fa', { user: 'bob2', ip: '3.3.3.3', body: { ticket, code: totp.hotp(key, step + 1) } }); assert.strictEqual(r.status, 200); assert.strictEqual(r.body.mfa, true); t('correct next code signs in');
  r = await call('POST', '/api/login/2fa', { ip: '3.3.3.3', body: { ticket, code: totp.hotp(key, step + 1) } }); assert.strictEqual(r.status, 401); t('ticket cannot be reused');
  r = await call('POST', '/api/login', { ip: '2.2.2.2', body: { email: 'bob@mail.com', password: 'Nu7#kR4&wQe-Lp' } }); const t2 = r.body.ticket; let last;
  for (let i = 0; i < 7; i++) last = (await call('POST', '/api/login/2fa', { ip: '2.2.2.2', body: { ticket: t2, code: String(111111 + i) } })).status;
  assert.ok([401, 429].includes(last)); assert.strictEqual(last, 401); t('ticket dies after 5 wrong codes (result of 7th try: ' + last + ' = dead ticket)');
  r = await call('POST', '/api/2fa/disable', { user: 'bob2', body: { password: 'wrong', code: totp.hotp(key, step + 2) } }); assert.strictEqual(r.status, 401); t('cannot disable 2FA without password');

  // ---- alerts for admins ----
  r = await call('GET', '/api/admin/alerts', { user: 'admin' }); assert.strictEqual(r.status, 200); assert.ok(r.body.some((x) => x.action === 'login_failed')); t('admin alert counts: ' + JSON.stringify(r.body));

  // ---- error handling ----
  const real = db.prepare.bind(db); db.prepare = () => { throw new Error('boom: secret internal detail'); };
  r = await call('POST', '/api/register', { body: { email: 'q@q.com', password: 'Qx9!mP2$vLw-Zt' } }); db.prepare = real;
  assert.strictEqual(r.status, 500); assert.ok(!JSON.stringify(r.body).includes('boom')); t('internal error returns a generic 500, no details leaked');
  console.log('\nALL SERVER TESTS PASSED');
  process.exit(0);
})().catch((e) => { console.error('\nFAILED:', e.message); process.exit(1); });
