'use strict';
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const path = require('path');
const { scan } = require('./scanner');

const PROD = process.env.NODE_ENV === 'production';
const PORT = process.env.PORT || 3000;
const SESSION_MS = 8 * 60 * 60 * 1000;

// ---------- Database ----------
const db = new Database(process.env.DB_PATH || path.join(__dirname, 'secumesh.db'));
db.pragma('journal_mode = WAL');
db.exec(`
create table if not exists users(id integer primary key, email text unique not null, hash text not null, role text not null default 'user', created integer not null);
create table if not exists sessions(token_hash text primary key, user_id integer not null, expires integer not null);
create table if not exists scans(id integer primary key, user_id integer not null, target text not null, score integer, result text, created integer not null);
create table if not exists audit(id integer primary key, user_id integer, action text not null, detail text, created integer not null);
`);
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const audit = (uid, action, detail) =>
  db.prepare('insert into audit(user_id,action,detail,created) values(?,?,?,?)').run(uid || null, action, String(detail || '').slice(0, 300), Date.now());

// ---------- Seed the 5 team admins (from env, never from code) ----------
for (const pair of (process.env.ADMIN_SEED || '').split(',')) {
  const i = pair.indexOf(':');
  if (i < 1) continue;
  const email = pair.slice(0, i).trim().toLowerCase();
  const pw = pair.slice(i + 1);
  if (pw.length < 10) { console.warn('Skipping admin (password < 10 chars):', email); continue; }
  const u = db.prepare('select id from users where email=?').get(email);
  if (!u) db.prepare('insert into users(email,hash,role,created) values(?,?,?,?)').run(email, bcrypt.hashSync(pw, 12), 'admin', Date.now());
  else db.prepare("update users set role='admin' where id=?").run(u.id);
}

// ---------- "Is this target SecuMesh itself?" ----------
const normHost = (h) => String(h).toLowerCase().replace(/\.$/, '').replace(/^www\./, '');
const configuredSelf = (process.env.SELF_HOSTS || '').split(',').map(normHost).filter((s) => s && s !== 'www.');
if (process.env.RENDER_EXTERNAL_HOSTNAME) configuredSelf.push(normHost(process.env.RENDER_EXTERNAL_HOSTNAME));
const selfSet = (req) => new Set([...configuredSelf, 'localhost', normHost(req.hostname)]);

// ---------- App ----------
const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use((req, res, next) => {
  res.setHeader('X-SecuMesh-Instance', '1'); // lets the scanner recognise us even behind a CNAME
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(), payment=(), usb=()');
  next();
});
const csp = helmet.contentSecurityPolicy.getDefaultDirectives();
if (!PROD) delete csp['upgrade-insecure-requests'];
app.use(helmet({ contentSecurityPolicy: { directives: csp }, crossOriginEmbedderPolicy: false }));
app.use(express.json({ limit: '10kb' }));
app.get('/healthz', (req, res) => res.send('ok'));

// CSRF defence: state-changing API calls must carry a custom header (not sendable cross-site without CORS preflight)
app.use('/api', (req, res, next) => {
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method) && req.get('x-secumesh') !== '1')
    return res.status(403).json({ error: 'Missing CSRF header' });
  next();
});

function cookie(req, name) {
  for (const part of (req.headers.cookie || '').split(';')) {
    const [k, ...v] = part.trim().split('=');
    if (k === name) return decodeURIComponent(v.join('='));
  }
  return null;
}
function auth(req, res, next) {
  const tok = cookie(req, 'sm_sid');
  const row = tok && db.prepare('select u.id,u.email,u.role,s.expires from sessions s join users u on u.id=s.user_id where s.token_hash=?').get(sha(tok));
  if (!row || row.expires < Date.now()) return res.status(401).json({ error: 'Not signed in' });
  req.user = row;
  next();
}
const adminOnly = (req, res, next) => (req.user.role === 'admin' ? next() : res.status(403).json({ error: 'Security Admin only' }));

function startSession(res, userId) {
  const tok = crypto.randomBytes(32).toString('hex');
  db.prepare('insert into sessions(token_hash,user_id,expires) values(?,?,?)').run(sha(tok), userId, Date.now() + SESSION_MS);
  res.cookie('sm_sid', tok, { httpOnly: true, sameSite: 'lax', secure: PROD, maxAge: SESSION_MS, path: '/' });
}

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false, message: { error: 'Too many attempts. Try again in 15 minutes.' } });
const DUMMY = bcrypt.hashSync('dummy-password-for-timing', 12);
const emailOk = (e) => typeof e === 'string' && e.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e);

app.post('/api/register', authLimiter, (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const pw = req.body?.password;
  if (!emailOk(email)) return res.status(400).json({ error: 'Enter a valid email address' });
  if (typeof pw !== 'string' || pw.length < 10 || pw.length > 72) return res.status(400).json({ error: 'Password must be 10 to 72 characters' });
  if (db.prepare('select 1 from users where email=?').get(email)) return res.status(409).json({ error: 'This email is already registered' });
  const info = db.prepare('insert into users(email,hash,role,created) values(?,?,?,?)').run(email, bcrypt.hashSync(pw, 12), 'user', Date.now());
  audit(info.lastInsertRowid, 'register', email);
  startSession(res, info.lastInsertRowid);
  res.json({ email, role: 'user' });
});

app.post('/api/login', authLimiter, (req, res) => {
  const email = String(req.body?.email || '').trim().toLowerCase();
  const pw = String(req.body?.password || '');
  const u = db.prepare('select * from users where email=?').get(email);
  const ok = bcrypt.compareSync(pw.slice(0, 72), u ? u.hash : DUMMY);
  if (!u || !ok) { audit(u?.id, 'login_failed', email); return res.status(401).json({ error: 'Wrong email or password' }); }
  audit(u.id, 'login', email);
  startSession(res, u.id);
  res.json({ email: u.email, role: u.role });
});

app.post('/api/logout', auth, (req, res) => {
  const tok = cookie(req, 'sm_sid');
  if (tok) db.prepare('delete from sessions where token_hash=?').run(sha(tok));
  res.clearCookie('sm_sid', { path: '/' });
  res.json({ ok: true });
});

app.get('/api/me', auth, (req, res) => res.json({ email: req.user.email, role: req.user.role }));

// ---------- Scanning ----------
const inFlight = new Set();
const scanLimiter = rateLimit({
  windowMs: 60 * 60 * 1000, limit: 15, standardHeaders: true, legacyHeaders: false,
  keyGenerator: (req) => 'u' + req.user.id,
  skip: (req) => req.user.role === 'admin',
  message: { error: 'Scan limit reached (15 per hour). Try again later.' },
  validate: false,
});

app.post('/api/scan', auth, scanLimiter, async (req, res) => {
  if (req.body?.authorized !== true) return res.status(400).json({ error: 'Confirm that you are allowed to test this site' });
  let u;
  try { u = new URL(String(req.body?.url || '')); } catch { return res.status(400).json({ error: 'Enter a full URL, like https://example.com' }); }
  if (!['http:', 'https:'].includes(u.protocol)) return res.status(400).json({ error: 'Only http and https URLs are supported' });

  const isAdmin = req.user.role === 'admin';
  const selves = selfSet(req);
  const guard = {
    host(h) { if (!isAdmin && selves.has(normHost(h))) { const e = new Error('SELF_TARGET'); e.code = 'SELF_TARGET'; throw e; } },
    resp(r) { if (!isAdmin && r.headers['x-secumesh-instance']) { const e = new Error('SELF_TARGET'); e.code = 'SELF_TARGET'; throw e; } },
  };
  try { guard.host(u.hostname); } catch {
    audit(req.user.id, 'scan_blocked_self', u.href);
    return res.status(403).json({ error: 'Only Security Admins can scan the SecuMesh site itself.' });
  }
  if (inFlight.has(req.user.id)) return res.status(429).json({ error: 'You already have a scan running' });
  inFlight.add(req.user.id);
  try {
    const result = await scan(u.href, guard);
    const info = db.prepare('insert into scans(user_id,target,score,result,created) values(?,?,?,?,?)').run(req.user.id, u.href, result.score, JSON.stringify(result), Date.now());
    audit(req.user.id, 'scan', u.href);
    res.json({ id: info.lastInsertRowid, ...result });
  } catch (e) {
    if (e.code === 'SELF_TARGET') { audit(req.user.id, 'scan_blocked_self', u.href); return res.status(403).json({ error: 'Only Security Admins can scan the SecuMesh site itself.' }); }
    const msg = { BLOCKED_ADDRESS: 'That address points to a private or internal network and cannot be scanned', PORT_NOT_ALLOWED: 'Only ports 80, 443, 8080 and 8443 are allowed' }[e.message];
    res.status(msg ? 400 : 502).json({ error: msg || 'Could not reach the site (timeout, DNS error or connection refused)' });
  } finally { inFlight.delete(req.user.id); }
});

// History. Users see only their own scans; admins can see all (object-level authorization, SR02).
app.get('/api/scans', auth, (req, res) => {
  const all = req.user.role === 'admin' && req.query.all === '1';
  const rows = db.prepare(`select s.id,s.target,s.score,s.created,u.email from scans s join users u on u.id=s.user_id ${all ? '' : 'where s.user_id=?'} order by s.id desc limit 100`).all(...(all ? [] : [req.user.id]));
  res.json(rows);
});
app.get('/api/scans/:id', auth, (req, res) => {
  const row = db.prepare('select * from scans where id=?').get(Number(req.params.id));
  if (!row || (row.user_id !== req.user.id && req.user.role !== 'admin')) return res.status(404).json({ error: 'Not found' });
  res.json({ id: row.id, ...JSON.parse(row.result) });
});

// ---------- Admin ----------
app.get('/api/admin/users', auth, adminOnly, (req, res) =>
  res.json(db.prepare('select id,email,role,created from users order by id').all()));
app.get('/api/admin/audit', auth, adminOnly, (req, res) =>
  res.json(db.prepare('select a.id,a.action,a.detail,a.created,u.email from audit a left join users u on u.id=a.user_id order by a.id desc limit 200').all()));

app.use('/api', (req, res) => res.status(404).json({ error: 'Not found' }));
app.use(express.static(path.join(__dirname, 'public')));
app.use((err, req, res, next) => { // never leak stack traces (A10)
  if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Invalid JSON' });
  console.error(err);
  res.status(500).json({ error: 'Something went wrong' });
});

setInterval(() => db.prepare('delete from sessions where expires<?').run(Date.now()), 60 * 60 * 1000).unref();
app.listen(PORT, () => console.log('SecuMesh running on port ' + PORT));
