'use strict';
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const config = require('./config');
const { db } = require('./db');

/* สแนปช็อตฐานข้อมูล + คัดลอกไฟล์สื่อใหม่ (incremental) */
async function backup() {
  const out = config.dirs.backups;
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const dbFile = path.join(out, `db-${stamp}.sqlite`);
  db.exec(`VACUUM INTO '${dbFile.replace(/'/g, "''")}'`);
  await fsp.chmod(dbFile, 0o600);
  let copied = 0;
  for (const name of ['media', 'thumbs']) {
    const target = path.join(out, name);
    await fsp.mkdir(target, { recursive: true });
    for (const f of await fsp.readdir(config.dirs[name])) {
      const to = path.join(target, f);
      if (!fs.existsSync(to)) { await fsp.copyFile(path.join(config.dirs[name], f), `${to}.tmp`); await fsp.rename(`${to}.tmp`, to); copied++; }
    }
  }
  const key = path.join(config.dirs.data, 'secret.key');
  if (fs.existsSync(key)) await fsp.copyFile(key, path.join(out, 'secret.key'));
  const old = (await fsp.readdir(out)).filter((f) => /^db-.*\.sqlite$/.test(f)).sort().slice(0, -14);
  for (const f of old) await fsp.rm(path.join(out, f));
  return { dbFile, copied };
}
module.exports = { backup };
