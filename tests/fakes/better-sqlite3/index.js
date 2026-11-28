const { DatabaseSync } = require('node:sqlite');
module.exports = class Database {
  constructor(file) { this.d = new DatabaseSync(file); }
  pragma(s) { try { this.d.exec('PRAGMA ' + s); } catch {} }
  exec(sql) { return this.d.exec(sql); }
  prepare(sql) { const st = this.d.prepare(sql); return {
    run: (...a) => { const r = st.run(...a); return { changes: r.changes, lastInsertRowid: Number(r.lastInsertRowid) }; },
    get: (...a) => st.get(...a), all: (...a) => st.all(...a) }; }
  close() { this.d.close(); }
};
