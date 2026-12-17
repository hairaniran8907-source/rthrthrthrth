'use strict';
const express = require('express');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const path = require('node:path');
const { pipeline } = require('node:stream/promises');
const { Transform } = require('node:stream');
const config = require('../config');
const { get, all, run, setting } = require('../db');
const sec = require('../security');
const media = require('../media');
const { html, fmtSize } = require('../views');
const { text, readMeta, creditId, metaFields, freeBytes } = require('../common');

const tmpPath = (id) => path.join(config.dirs.tmp, `${path.basename(id)}.part`);
const partSize = (id) => fsp.stat(tmpPath(id)).then((s) => s.size, () => 0);

async function maxBytes() {
  const { free } = await freeBytes(config.dirs.data);
  const reserved = get('SELECT COALESCE(SUM(size),0) n FROM uploads').n;
  const space = Math.max(0, free - config.diskReserveBytes - reserved);
  return config.maxUploadBytes ? Math.min(config.maxUploadBytes, space) : space;
}

async function uploadForm(req) {
  return html`<form id="upload" class="card form" data-base="${req.baseUrl}${req.uploadPrefix}" data-chunk="${config.chunkBytes}">
<label>ไฟล์วิดีโอหรือเสียง (สูงสุด ${fmtSize(await maxBytes())})<input type="file" name="file" required accept="video/*,audio/*,.mkv,.flac"></label>
${metaFields()}
<label class="check"><input type="checkbox" required> ฉันมีสิทธิ์เผยแพร่ไฟล์นี้และยินยอมให้ผู้อื่นดาวน์โหลด</label>
<progress max="100" value="0" hidden></progress><p class="status" role="status"></p>
<button class="btn">อัปโหลด</button></form>`;
}

/* API อัปโหลดแบบแบ่งชิ้น ต่อจากจุดเดิมได้ ใช้ร่วมกันทั้งสมาชิกและแอดมิน */
function uploadApi({ autoPublish }) {
  const r = express.Router();
  const busy = new Set();
  const own = (req, res) => {
    const u = get('SELECT * FROM uploads WHERE id=? AND user_id=?', req.params.id, req.user.id);
    if (!u) res.status(404).json({ error: 'ไม่พบรายการอัปโหลด' });
    return u;
  };

  r.post('/', express.json({ limit: '50kb' }), sec.csrfProtect, async (req, res) => {
    if (!autoPublish) {
      if (setting('uploads_open') !== '1') return res.status(403).json({ error: 'ขณะนี้ปิดรับการอัปโหลด' });
      if (!sec.hit(`up:${req.user.id}`, 20, 3600_000)) return res.status(429).json({ error: 'อัปโหลดบ่อยเกินไป ลองใหม่ภายหลัง' });
      if (get('SELECT COUNT(*) n FROM uploads WHERE user_id=?', req.user.id).n >= 3) return res.status(429).json({ error: 'มีการอัปโหลดค้างครบ 3 รายการแล้ว' });
      if (get("SELECT COUNT(*) n FROM media WHERE user_id=? AND status IN('processing','pending')", req.user.id).n >= 20) return res.status(429).json({ error: 'มีสื่อรออนุมัติมากเกินไป' });
    }
    const body = req.body || {};
    const { data, error } = readMeta(body);
    if (error) return res.status(400).json({ error });
    const size = Number(body.size);
    if (!Number.isSafeInteger(size) || size <= 0) return res.status(400).json({ error: 'ขนาดไฟล์ไม่ถูกต้อง' });
    if (size > await maxBytes()) return res.status(413).json({ error: 'ไฟล์ใหญ่เกินกว่าที่โฮสต์รองรับ' });
    const id = sec.random(12);
    data.orig_name = text(body.filename, 200) || 'file';
    run('INSERT INTO uploads VALUES(?,?,?,?,?)', id, req.user.id, JSON.stringify(data), size, Date.now());
    res.json({ id, offset: 0 });
  });

  r.get('/:id', async (req, res) => {
    const u = own(req, res);
    if (u) res.json({ offset: await partSize(u.id), size: u.size });
  });

  r.put('/:id', sec.csrfProtect, async (req, res) => {
    const u = own(req, res);
    if (!u) return;
    if (busy.has(u.id)) return res.status(409).json({ error: 'กำลังรับข้อมูลอยู่' });
    busy.add(u.id);
    try {
      const offset = await partSize(u.id);
      if (Number(req.query.offset) !== offset) return res.status(409).json({ offset });
      let got = 0;
      const cap = Math.min(config.chunkBytes, u.size - offset);
      const guard = new Transform({ transform(c, _e, cb) { got += c.length; cb(got > cap ? new Error('chunk too large') : null, c); } });
      await pipeline(req, guard, fs.createWriteStream(tmpPath(u.id), { flags: 'a', mode: 0o600 }));
      res.json({ offset: offset + got });
    } catch {
      if (!res.headersSent && !req.destroyed) res.status(400).json({ error: 'รับข้อมูลไม่สำเร็จ' });
    } finally { busy.delete(u.id); }
  });

  r.post('/:id/complete', sec.csrfProtect, async (req, res) => {
    const u = own(req, res);
    if (!u) return;
    if (busy.has(u.id) || await partSize(u.id) !== u.size) return res.status(409).json({ error: 'ไฟล์ยังไม่ครบ' });
    const meta = JSON.parse(u.meta);
    // ลบรายการก่อน (synchronous) กันการเรียก complete ซ้ำ
    if (!run('DELETE FROM uploads WHERE id=?', u.id).changes) return res.status(409).json({ error: 'ดำเนินการไปแล้ว' });
    const id = sec.random(9);
    await fsp.rename(tmpPath(u.id), media.mediaPath(id));
    run(`INSERT INTO media(id,user_id,title,description,category_id,credit_id,orig_name,stored_name,size,auto_publish,created_at)
      VALUES(?,?,?,?,?,?,?,?,?,?,?)`, id, req.user.id, meta.title, meta.description, meta.category_id,
    creditId(meta.credit_name, meta.source_url), meta.orig_name, id, u.size, autoPublish ? 1 : 0, Date.now());
    sec.audit(req, 'upload', `${id} ${meta.title}`);
    media.enqueue(id);
    res.json({ id, redirect: autoPublish ? `/admin/media/${id}` : '/me' });
  });

  return r;
}

async function cleanStale() {
  for (const u of all('SELECT id FROM uploads WHERE created_at<?', Date.now() - 24 * 3600_000)) {
    await fsp.rm(tmpPath(u.id), { force: true });
    run('DELETE FROM uploads WHERE id=?', u.id);
  }
}

module.exports = { uploadApi, uploadForm, cleanStale };
