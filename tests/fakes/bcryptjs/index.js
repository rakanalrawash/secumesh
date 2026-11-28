const c = require('crypto'); const h = (p) => 'bc$' + c.createHash('sha256').update(String(p)).digest('hex');
module.exports = { hashSync: (p) => h(p), compare: (p, hash, cb) => setImmediate(() => cb(null, hash === h(p))), hash: (p, r, cb) => setImmediate(() => cb(null, h(p))) };
