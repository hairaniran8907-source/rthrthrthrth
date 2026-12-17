'use strict';
const fsp = require('node:fs/promises');
const { get, all, run } = require('./db');
const { html } = require('./views');

const text = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
function cleanUrl(v) {
  const s = text(v, 500);
  if (!s) return '';
  try { const u = new URL(s); return ['http:', 'https:'].includes(u.protocol) ? u.href : null; } catch { return null; }
}
// ตรวจข้อมูลสื่อที่กรอก คืน { error } หรือ { data }
function readMeta(body) {
  const data = {
    title: text(body.title, 150), description: text(body.description, 5000),
    category_id: Number(body.category_id) || 0, credit_name: text(body.credit_name, 150),
    source_url: cleanUrl(body.source_url),
  };
  if (!data.title || !data.credit_name) return { error: 'กรุณากรอกชื่อสื่อและเครดิตเจ้าของผลงาน' };
  if (data.source_url === null) return { error: 'ลิงก์ต้นฉบับต้องขึ้นต้นด้วย http:// หรือ https://' };
  if (!get('SELECT 1 FROM categories WHERE id=?', data.category_id)) return { error: 'กรุณาเลือกหมวดหมู่' };
  return { data };
}
function creditId(name, url) {
  run('INSERT OR IGNORE INTO credits(name,url) VALUES(?,?)', name, url);
  return get('SELECT id FROM credits WHERE name=? AND url=?', name, url).id;
}
const categoryOptions = (selected) => all('SELECT * FROM categories ORDER BY id').map((c) => html`<option value="${c.id}" ${c.id === selected ? 'selected' : ''}>${c.name}</option>`);
const metaFields = (m = {}) => html`
<label>ชื่อสื่อ<input name="title" required maxlength="150" value="${m.title}"></label>
<label>หมวดหมู่<select name="category_id" required><option value="">เลือกหมวดหมู่</option>${categoryOptions(m.category_id)}</select></label>
<label>รายละเอียด<textarea name="description" rows="4" maxlength="5000">${m.description}</textarea></label>
<label>เครดิตเจ้าของผลงาน<input name="credit_name" required maxlength="150" value="${m.credit_name}"></label>
<label>ลิงก์ต้นฉบับ (ถ้ามี)<input name="source_url" type="url" maxlength="500" value="${m.source_url}"></label>`;

const MEDIA_SQL = `SELECT m.*, u.username, c.name category, k.name credit_name, k.url source_url,
  (SELECT COUNT(*) FROM likes l WHERE l.media_id=m.id) likes
  FROM media m JOIN users u ON u.id=m.user_id
  LEFT JOIN categories c ON c.id=m.category_id LEFT JOIN credits k ON k.id=m.credit_id`;

async function freeBytes(dir) {
  const s = await fsp.statfs(dir);
  return { free: s.bavail * s.bsize, total: s.blocks * s.bsize };
}

module.exports = { text, cleanUrl, readMeta, creditId, categoryOptions, metaFields, MEDIA_SQL, freeBytes };
