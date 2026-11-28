// Minimal stand-in for Express, only to exercise server.js route logic offline.
function express() {
  const app = { routes: [], mws: [], seq: [] };
  const add = (kind) => (p, ...fns) => { if (typeof p === 'function') { fns.unshift(p); p = null; } app.seq.push({ kind, path: p, fns }); return app; };
  app.use = add('use'); app.get = add('GET'); app.post = add('POST');
  app.set = () => app; app.disable = () => app;
  app.listen = (port, cb) => { cb && cb(); return {}; };
  return app;
}
express.json = () => (req, res, next) => next();
express.static = () => (req, res, next) => next();
module.exports = express;
