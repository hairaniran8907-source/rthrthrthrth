'use strict';
const { get, setting } = require('./db');
const config = require('./config');

/* เทมเพลตที่ escape ทุกค่าโดยอัตโนมัติ (กัน XSS) */
class Safe { constructor(s) { this.s = s; } toString() { return this.s; } }
const esc = (v) => String(v ?? '').replace(/[&<>"'`]/g, (c) => `&#${c.charCodeAt(0)};`);
const render = (v) => (v instanceof Safe ? v.s : Array.isArray(v) ? v.map(render).join('') : v === false || v === null || v === undefined ? '' : esc(v));
const html = (strings, ...vals) => new Safe(strings.reduce((out, s, i) => out + s + (i < vals.length ? render(vals[i]) : ''), ''));

const fmtSize = (n) => { const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0; let v = n; while (v >= 1024 && i < 4) { v /= 1024; i++; } return `${v.toFixed(i ? 1 : 0)} ${u[i]}`; };
const fmtDate = (t) => (t ? new Date(t).toLocaleString('th-TH', { dateStyle: 'medium', timeStyle: 'short' }) : '-');
const fmtDur = (s) => { if (!s) return ''; const x = Math.round(s); const h = Math.floor(x / 3600); const m = Math.floor((x % 3600) / 60); return `${h ? `${h}:${String(m).padStart(2, '0')}` : m}:${String(x % 60).padStart(2, '0')}`; };
const STATUS = { processing: 'กำลังตรวจสอบ', pending: 'รออนุมัติ', approved: 'เผยแพร่แล้ว', rejected: 'ถูกปฏิเสธ' };
const SCAN = { waiting: 'รอสแกน', clean: 'สแกนผ่าน', infected: 'พบมัลแวร์', too_large: 'ใหญ่เกินกว่าจะสแกน', error: 'สแกนไม่สำเร็จ', disabled: 'ยังไม่ได้ตั้งค่าตัวสแกน', duplicate: 'ไฟล์ซ้ำ', invalid: 'ไฟล์ไม่ถูกต้อง' };

const csrfField = (req) => html`<input type="hidden" name="_csrf" value="${req.csrf}">`;
const honeypot = html`<input class="hp" name="website" tabindex="-1" autocomplete="off">`;
const turnstile = () => (config.turnstileSite ? html`<div class="cf-turnstile" data-sitekey="${config.turnstileSite}"></div><script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>` : '');

const doc = (req, title, bodyClass, content) => `<!doctype html>${html`<html lang="th"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="csrf" content="${req.csrf}">
<meta name="theme-color" content="#6d4aff"><title>${title} · ${setting('site_name')}</title>
<link rel="stylesheet" href="/static/style.css"><script src="/static/app.js" defer></script></head>
<body class="${bodyClass}">${content}</body></html>`}`;

function page(req, title, content, { q = '', flash = '' } = {}) {
  return doc(req, title, 'site', html`
<header class="top">
  <a class="up" href="/upload" aria-label="อัปโหลด">UP</a>
  <form class="search" action="/" method="get" role="search">
    <input type="search" name="q" value="${q}" placeholder="ค้นหาวิดีโอ คลิป เสียง…" aria-label="ค้นหา" maxlength="100">
    <button aria-label="ค้นหา"><svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round"><circle cx="10" cy="10" r="6.5"/><path d="m15 15 6 6"/></svg></button>
  </form>
</header>
<nav class="account"><a href="/">${setting('site_name')}</a><span></span>
${req.user ? html`<a href="/me">สื่อของฉัน (${req.user.username})</a><form method="post" action="/logout">${csrfField(req)}<button class="link">ออกจากระบบ</button></form>`
    : html`<a href="/login">เข้าสู่ระบบ</a><a href="/register">สมัครสมาชิก</a>`}
</nav>
<main>${flash ? html`<p class="flash">${flash}</p>` : ''}${content}</main>
<footer>ไม่มีโฆษณา · รับชมและดาวน์โหลดฟรี</footer>`);
}

function adminPage(req, title, content, { flash = '' } = {}) {
  const links = [['/admin', 'ภาพรวม'], ['/admin/media', 'สื่อ'], ['/admin/upload', 'อัปโหลด'], ['/admin/users', 'สมาชิก'], ['/admin/credits', 'เครดิต/แหล่งที่มา'], ['/admin/categories', 'หมวดหมู่'], ['/admin/logs', 'ประวัติ'], ['/admin/storage', 'พื้นที่/สำรอง'], ['/admin/security', 'ความปลอดภัย'], ['/admin/settings', 'ตั้งค่า']];
  const unseen = req.user ? get('SELECT COUNT(*) n FROM alerts WHERE seen=0').n : 0;
  return doc(req, `แอดมิน - ${title}`, 'admin', html`
${req.user ? html`<aside><strong>Media Vault Admin</strong>
${links.map(([h, t]) => html`<a href="${h}">${t}${h === '/admin' && unseen ? html` <b class="badge">${unseen}</b>` : ''}</a>`)}
<form method="post" action="/admin/logout">${csrfField(req)}<button class="link">ออกจากระบบ</button></form></aside>` : ''}
<main>${flash ? html`<p class="flash">${flash}</p>` : ''}<h1>${title}</h1>${content}</main>`);
}

/* เลขหน้าเป็นกลุ่มละ 3: ◄ 1 2 3 ► */
function pager(current, total, params) {
  if (total <= 1) return '';
  const link = (p, label, cls = '') => html`<a class="${cls}" href="?${new URLSearchParams({ ...params, page: p }).toString()}">${label}</a>`;
  const first = Math.floor((current - 1) / 3) * 3 + 1;
  const nums = [];
  for (let p = first; p < first + 3 && p <= total; p++) nums.push(link(p, p, p === current ? 'on' : ''));
  return html`<nav class="pager" aria-label="เลขหน้า">
${first > 1 ? link(first - 1, '◄') : html`<span>◄</span>`}${nums}${first + 3 <= total ? link(first + 3, '►') : html`<span>►</span>`}</nav>`;
}

module.exports = { html, page, adminPage, pager, csrfField, honeypot, turnstile, fmtSize, fmtDate, fmtDur, STATUS, SCAN };
