'use strict';
const express = require('express');
const { get, all, run, setting } = require('../db');
const sec = require('../security');
const media = require('../media');
const v = require('../views');
const { html, page } = v;
const { text, MEDIA_SQL } = require('../common');
const { sendMedia, sendThumb } = require('./serve');
const { uploadApi, uploadForm } = require('./upload');

const r = express.Router();
const voter = (req) => (req.user ? `u:${req.user.id}` : `v:${req.visitor}`);

const heart = (req, m) => {
  const liked = !!get('SELECT 1 FROM likes WHERE media_id=? AND voter=?', m.id, voter(req));
  return html`<form class="like" method="post" action="/m/${m.id}/like">${v.csrfField(req)}
<button class="heart ${liked ? 'on' : ''}" aria-label="ถูกใจ" aria-pressed="${liked}"><svg viewBox="0 0 24 24" width="30" height="30"><path d="M12 21S3 15 3 8.8C3 5.9 5.1 4 7.6 4c1.8 0 3.4 1 4.4 2.6C13 5 14.6 4 16.4 4 18.9 4 21 5.9 21 8.8 21 15 12 21 12 21Z"/></svg><span>${m.likes}</span></button></form>`;
};
const card = (req, m) => html`<article class="item">
<div class="thumb"><a href="/m/${m.id}" aria-label="${m.title}">${m.has_thumb ? html`<img src="/media/${m.id}/thumb" alt="" loading="lazy">` : html`<span class="note">${m.kind === 'audio' ? '♫' : '▶'}</span>`}<small>${v.fmtDur(m.duration)}</small></a>${heart(req, m)}</div>
<div class="meta"><span class="avatar" aria-hidden="true">${[...m.username][0].toUpperCase()}</span>
<div><b>${m.username}</b><a href="/m/${m.id}">${m.title}</a><span>${m.category || 'ไม่มีหมวดหมู่'} · เครดิต: ${m.credit_name || '-'}</span></div></div></article>`;

r.get('/', (req, res) => {
  const q = text(req.query.q, 100);
  const cat = Number(req.query.cat) || 0;
  const where = ["m.status='approved'"];
  const args = [];
  if (q) {
    const like = `%${q.replace(/[\\%_]/g, '\\$&')}%`;
    where.push("(m.title LIKE ? ESCAPE '\\' OR m.description LIKE ? ESCAPE '\\' OR k.name LIKE ? ESCAPE '\\')");
    args.push(like, like, like);
  }
  if (cat) { where.push('m.category_id=?'); args.push(cat); }
  const size = Number(setting('page_size')) || 4;
  const cond = where.join(' AND ');
  const total = get(`SELECT COUNT(*) n FROM media m LEFT JOIN credits k ON k.id=m.credit_id WHERE ${cond}`, ...args).n;
  const pages = Math.max(1, Math.ceil(total / size));
  const current = Math.min(pages, Math.max(1, Math.floor(Number(req.query.page)) || 1));
  const items = all(`${MEDIA_SQL} WHERE ${cond} ORDER BY m.published_at DESC, m.id LIMIT ? OFFSET ?`, ...args, size, (current - 1) * size);
  const params = { ...(q && { q }), ...(cat && { cat }) };
  const chip = (id, name) => html`<a class="${id === cat ? 'on' : ''}" href="/?${new URLSearchParams({ ...(q && { q }), ...(id && { cat: id }) }).toString()}">${name}</a>`;
  res.send(page(req, q ? `ค้นหา ${q}` : 'หน้าแรก', html`
<nav class="chips">${chip(0, 'ทั้งหมด')}${all('SELECT * FROM categories ORDER BY id').map((c) => chip(c.id, c.name))}</nav>
${items.length ? html`<section class="grid">${items.map((m) => card(req, m))}</section>` : html`<p class="empty">ยังไม่มีสื่อ${q ? 'ที่ตรงกับคำค้น' : ''}</p>`}
${v.pager(current, pages, params)}`, { q }));
});

function visible(req, res) {
  const m = get(`${MEDIA_SQL} WHERE m.id=?`, req.params.id);
  if (!m || (m.status !== 'approved' && m.user_id !== req.user?.id)) { res.status(404).send(page(req, 'ไม่พบ', html`<p class="empty">ไม่พบสื่อนี้</p>`)); return null; }
  return m;
}

r.get('/m/:id', (req, res) => {
  const m = visible(req, res);
  if (!m) return;
  if (m.status === 'approved' && sec.hit(`view:${req.ip}:${m.id}`, 1, 3600_000)) run('UPDATE media SET views=views+1 WHERE id=?', m.id);
  const src = `/media/${m.id}/file`;
  res.send(page(req, m.title, html`<article class="detail">
${m.kind === 'audio' ? html`<audio controls preload="metadata" src="${src}"></audio>` : html`<video controls playsinline preload="metadata" src="${src}" ${m.has_thumb ? html`poster="/media/${m.id}/thumb"` : ''}></video>`}
${['mkv', 'mov'].includes(m.ext) ? html`<p class="hint">บางเบราว์เซอร์เล่นไฟล์ ${m.ext} ไม่ได้ กรุณาดาวน์โหลดเพื่อรับชม</p>` : ''}
<h1>${m.title}</h1>
<div class="actions">${heart(req, m)}<a class="btn" href="/media/${m.id}/download">ดาวน์โหลด (${v.fmtSize(m.size)})</a></div>
<p class="hint">${m.username} · ${m.category || '-'} · เข้าชม ${m.views} · ดาวน์โหลด ${m.downloads} · ${v.fmtDate(m.published_at)}</p>
<p class="desc">${m.description}</p>
<dl><dt>เครดิตเจ้าของผลงาน</dt><dd>${m.credit_name || '-'}</dd><dt>ลิงก์ต้นฉบับ</dt><dd>${m.source_url ? html`<a href="${m.source_url}" rel="noopener noreferrer nofollow" target="_blank">${m.source_url}</a>` : 'ไม่ระบุ'}</dd></dl></article>`));
});

r.get('/media/:id/file', (req, res) => { const m = visible(req, res); if (m) sendMedia(req, res, m, false); });
r.get('/media/:id/download', sec.limit('download', 200, 60_000), (req, res) => { const m = visible(req, res); if (m) sendMedia(req, res, m, true); });
r.get('/media/:id/thumb', (req, res) => { const m = visible(req, res); if (m) sendThumb(res, m); });

r.post('/m/:id/like', sec.limit('like', 60, 60_000), sec.csrfProtect, (req, res) => {
  const m = visible(req, res);
  if (!m) return;
  const removed = run('DELETE FROM likes WHERE media_id=? AND voter=?', m.id, voter(req)).changes;
  if (!removed) run('INSERT INTO likes VALUES(?,?)', m.id, voter(req));
  if (req.accepts(['html', 'json']) === 'json') return res.json({ liked: !removed, count: get('SELECT COUNT(*) n FROM likes WHERE media_id=?', m.id).n });
  res.redirect(303, `/m/${m.id}`);
});

/* ---------- สมาชิก ---------- */
const member = (req, res, next) => (req.user ? next() : res.redirect('/login'));
const verified = (req, res, next) => {
  if (!req.user) return req.method === 'GET' && !req.path.startsWith('/api') ? res.redirect('/login') : res.status(401).json({ error: 'กรุณาเข้าสู่ระบบ' });
  if (!req.user.verified) return res.status(403).send(page(req, 'ยืนยันอีเมล', html`<div class="card form"><p>กรุณายืนยันอีเมล ${req.user.email} ก่อนอัปโหลด</p><form method="post" action="/resend">${v.csrfField(req)}<button class="btn">ส่งอีเมลยืนยันอีกครั้ง</button></form></div>`));
  next();
};

r.get('/upload', verified, async (req, res) => {
  req.uploadPrefix = '/api/uploads';
  res.send(page(req, 'อัปโหลด', html`<h1>อัปโหลดสื่อ</h1><p class="hint">ไฟล์จะถูกตรวจสอบและรอแอดมินอนุมัติก่อนเผยแพร่</p>${await uploadForm(req)}`));
});
r.use('/api/uploads', verified, uploadApi({ autoPublish: false }));

r.get('/me', member, (req, res) => {
  const items = all(`${MEDIA_SQL} WHERE m.user_id=? ORDER BY m.created_at DESC LIMIT 200`, req.user.id);
  res.send(page(req, 'สื่อของฉัน', html`<h1>สื่อของฉัน</h1>
${items.length ? html`<div class="table"><table><tr><th>ชื่อ</th><th>สถานะ</th><th>ขนาด</th><th></th></tr>${items.map((m) => html`<tr>
<td><a href="/m/${m.id}">${m.title}</a></td><td>${v.STATUS[m.status]} <small>${m.note}</small></td><td>${v.fmtSize(m.size)}</td>
<td><form method="post" action="/me/${m.id}/delete" data-confirm="ลบสื่อนี้?">${v.csrfField(req)}<button class="link danger">ลบ</button></form></td></tr>`)}</table></div>` : html`<p class="empty">ยังไม่มีสื่อ <a href="/upload">อัปโหลด</a></p>`}
<p><a href="/account">เปลี่ยนรหัสผ่าน</a></p>`));
});
r.post('/me/:id/delete', member, sec.csrfProtect, async (req, res) => {
  const m = get('SELECT * FROM media WHERE id=? AND user_id=?', req.params.id, req.user.id);
  if (m && m.status !== 'processing') { run('DELETE FROM media WHERE id=?', m.id); await media.removeFiles(m); sec.audit(req, 'media.delete_own', `${m.id} ${m.title}`); }
  res.redirect(303, '/me');
});

module.exports = r;
