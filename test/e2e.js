'use strict';
// ทดสอบทั้งระบบกับเซิร์ฟเวอร์จริง (ClamAV ใช้ตัวจำลองโปรโตคอล clamd)
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const net = require('node:net');
const path = require('node:path');
const { spawn, execFileSync } = require('node:child_process');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vault-test-'));
const PORT = 3999; const CLAM = 3998;
const BASE = `http://127.0.0.1:${PORT}`;
let log = '';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let passed = 0;
const ok = (name) => { passed++; console.log(`  ✓ ${name}`); };

const clamd = net.createServer((s) => {
  let data = Buffer.alloc(0);
  s.on('data', (d) => {
    data = Buffer.concat([data, d]);
    if (data.subarray(-4).equals(Buffer.alloc(4))) s.end(data.includes('EICAR-TEST') ? 'stream: Test.Virus FOUND\0' : 'stream: OK\0');
  });
  s.on('error', () => {});
});

class Client {
  jar = new Map(); csrf = '';
  async req(url, { method = 'GET', form, json, body, headers = {}, csrf = true } = {}) {
    const h = { cookie: [...this.jar].map(([k, v]) => `${k}=${v}`).join('; '), ...headers };
    if (method !== 'GET' && csrf) h['x-csrf-token'] = this.csrf;
    if (form) { body = new URLSearchParams(form).toString(); h['content-type'] = 'application/x-www-form-urlencoded'; }
    if (json) { body = JSON.stringify(json); h['content-type'] = 'application/json'; }
    const res = await fetch(BASE + url, { method, headers: h, body, redirect: 'manual' });
    for (const c of res.headers.getSetCookie()) { const [kv] = c.split(';'); const i = kv.indexOf('='); this.jar.set(kv.slice(0, i), kv.slice(i + 1)); }
    res.text_ = Buffer.from(await res.arrayBuffer()).toString('utf8');
    const m = res.text_.match(/<meta name="csrf" content="([^"]+)"/);
    if (m) this.csrf = m[1];
    return res;
  }
  async upload(prefix, buf, meta) {
    const init = await this.req(prefix, { method: 'POST', json: { category_id: 1, credit_name: 'ผู้สร้าง', ...meta, size: buf.length, filename: 'x.mp4' } });
    assert.equal(init.status, 200, init.text_);
    const { id } = JSON.parse(init.text_);
    const half = Math.ceil(buf.length / 2);
    for (const [offset, end] of [[0, half], [half, buf.length]]) {
      const r = await this.req(`${prefix}/${id}?offset=${offset}`, { method: 'PUT', body: buf.subarray(offset, end), headers: { 'content-type': 'application/octet-stream' } });
      assert.equal(r.status, 200, r.text_);
    }
    const done = await this.req(`${prefix}/${id}/complete`, { method: 'POST' });
    assert.equal(done.status, 200, done.text_);
    return JSON.parse(done.text_).id;
  }
}

async function main() {
  const mp4 = path.join(tmp, 'a.mp4'); const wav = path.join(tmp, 'b.wav');
  execFileSync('ffmpeg', ['-v', 'error', '-f', 'lavfi', '-i', 'testsrc=duration=2:size=320x180:rate=10', '-pix_fmt', 'yuv420p', mp4]);
  execFileSync('ffmpeg', ['-v', 'error', '-f', 'lavfi', '-i', 'sine=duration=1', wav]);
  const video = fs.readFileSync(mp4);

  await new Promise((r) => clamd.listen(CLAM, '127.0.0.1', r));
  const server = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', 'src/server.js'], {
    cwd: path.join(__dirname, '..'),
    env: { ...process.env, PORT: String(PORT), HOST: '127.0.0.1', BASE_URL: BASE, DATA_DIR: path.join(tmp, 'data'), BACKUP_DIR: path.join(tmp, 'backups'), CLAMD_HOST: '127.0.0.1', CLAMD_PORT: String(CLAM), ADMIN_INITIAL_PASSWORD: '45454toon', SMTP_HOST: '', ADMIN_EMAIL: '', REQUIRE_SCAN: 'true', TURNSTILE_SECRET_KEY: '', TURNSTILE_SITE_KEY: '', ADMIN_ALLOWED_IPS: '', TRUST_PROXY: '0', APP_SECRET: 't'.repeat(40), DISK_RESERVE_GB: '0', MAX_UPLOAD_GB: '0' },
  });
  server.stdout.on('data', (d) => { log += d; }); server.stderr.on('data', (d) => { log += d; });
  try {
    for (let i = 0; i < 100; i++) { try { if ((await fetch(`${BASE}/healthz`)).ok) break; } catch { await sleep(100); } }

    const user = new Client(); const admin = new Client(); const guest = new Client();
    let r = await user.req('/register');
    assert.match(r.headers.get('content-security-policy'), /default-src 'self'/);
    r = await user.req('/register', { method: 'POST', form: { _csrf: user.csrf, username: 'somchai', email: 's@example.com', password: 'password-1234' } });
    assert.equal(r.status, 200); ok('สมัครสมาชิก');
    r = await user.req('/login', { method: 'POST', form: { login: 'somchai', password: 'password-1234' } });
    assert.equal(r.status, 303); await user.req('/');
    assert.equal((await user.req('/upload')).status, 403); ok('ยังไม่ยืนยันอีเมล อัปโหลดไม่ได้');
    await user.req(log.match(/\/verify\?token=[\w-]+/)[0]);
    assert.equal((await user.req('/upload')).status, 200); ok('ยืนยันอีเมลแล้วอัปโหลดได้');

    assert.equal((await user.req('/api/uploads', { method: 'POST', json: {}, csrf: false })).status, 403); ok('ป้องกัน CSRF');

    const xss = '<script>alert(1)</script>';
    const id = await user.upload('/api/uploads', video, { title: xss, description: 'ทดสอบ', source_url: 'https://example.com/original' });
    await sleep(2500);
    assert.equal((await guest.req(`/m/${id}`)).status, 404);
    assert.equal((await guest.req(`/media/${id}/file`)).status, 404); ok('ยังไม่อนุมัติ คนทั่วไปเข้าไม่ได้');

    const dup = await user.upload('/api/uploads', video, { title: 'ซ้ำ' });
    const fake = await user.upload('/api/uploads', Buffer.from('MZ this is not a video'.repeat(20)), { title: 'ปลอม' });
    const virus = await user.upload('/api/uploads', Buffer.concat([video, Buffer.from('EICAR-TEST')]), { title: 'ไวรัส' });
    await sleep(3000);
    r = await user.req('/me');
    assert.match(r.text_, /ไฟล์นี้มีอยู่ในระบบแล้ว/); ok('กันอัปโหลดซ้ำ');
    assert.match(r.text_, /ไม่ใช่ไฟล์วิดีโอ\/เสียง/); ok('กันไฟล์ปลอม');
    assert.match(r.text_, /พบมัลแวร์/); ok('ไฟล์ติดมัลแวร์ถูกปฏิเสธ');
    assert.ok(dup && fake && virus);

    await admin.req('/admin/login');
    r = await admin.req('/admin/login', { method: 'POST', form: { username: 'admin', password: '45454toon' } });
    assert.equal(r.headers.get('location'), '/admin/password');
    r = await admin.req('/admin/media');
    assert.equal(r.headers.get('location'), '/admin/password'); ok('บังคับเปลี่ยนรหัสผ่านครั้งแรก');
    await admin.req('/admin/password');
    const pw = 'new-admin-password-99';
    r = await admin.req('/admin/password', { method: 'POST', form: { current: '45454toon', password: pw, confirm: pw } });
    assert.match(r.headers.get('location'), /^\/admin\?/);
    assert.equal((await admin.req('/admin')).status, 200); ok('เปลี่ยนรหัสแอดมิน');
    assert.equal((await user.req('/admin/media')).headers.get('location'), '/admin/login'); ok('สมาชิกเข้าหน้าแอดมินไม่ได้');

    r = await admin.req(`/admin/media/${id}`); assert.match(r.text_, /สแกนผ่าน/);
    assert.ok(!r.text_.includes(xss));
    await admin.req(`/admin/media/${id}/approve`, { method: 'POST' });
    r = await guest.req(`/m/${id}`);
    assert.equal(r.status, 200);
    assert.ok(!r.text_.includes(xss) && r.text_.includes('&#60;script&#62;'));
    assert.match(r.text_, /example\.com\/original/); ok('อนุมัติแล้วเผยแพร่ พร้อมเครดิต และกัน XSS');
    r = await guest.req(`/media/${id}/file`, { headers: { range: 'bytes=0-99' } });
    assert.equal(r.status, 206); ok('สตรีมแบบ Range');
    r = await guest.req(`/media/${id}/download`);
    assert.match(r.headers.get('content-disposition'), /attachment/);
    assert.equal(Number(r.headers.get('content-length')), video.length); ok('ดาวน์โหลดโดยไม่ต้องสมัคร');
    assert.equal((await guest.req(`/media/${id}/thumb`)).status, 200); ok('ภาพตัวอย่าง');
    r = await guest.req(`/m/${id}/like`, { method: 'POST', headers: { accept: 'application/json' } });
    assert.equal(JSON.parse(r.text_).count, 1); ok('กดหัวใจ');
    r = await guest.req(`/?q=${encodeURIComponent("' OR 1=1 --")}`);
    assert.equal(r.status, 200); assert.ok(!r.text_.includes(`/m/${id}`)); ok('ค้นหาทน SQL Injection');
    r = await guest.req('/?q=script&cat=1'); assert.ok(r.text_.includes(`/m/${id}`)); ok('ค้นหาและหมวดหมู่');

    await admin.req('/admin/upload');
    const audioId = await admin.upload('/admin/api/uploads', fs.readFileSync(wav), { title: 'เสียงจากแอดมิน' });
    await sleep(2000);
    assert.equal((await guest.req(`/m/${audioId}`)).status, 200); ok('แอดมินอัปโหลดแล้วเผยแพร่ทันที (หลังสแกนผ่าน)');

    r = await admin.req('/admin/security');
    const secret = r.text_.match(/<code>([A-Z2-7]{32})<\/code>/)[1];
    const pending = r.text_.match(/name="pending" value="([^"]+)"/)[1].replace(/&#(\d+);/g, (_, n) => String.fromCharCode(n));
    process.env.APP_SECRET = 't'.repeat(40); process.env.DATA_DIR = path.join(tmp, 'helper');
    const { totpAt } = require('../src/security');
    r = await admin.req('/admin/2fa/enable', { method: 'POST', form: { pending, code: totpAt(secret, Math.floor(Date.now() / 30000)) } });
    assert.match(r.text_, /รหัสกู้คืน/);
    const recovery = r.text_.match(/<pre class="card">([^<]+)<\/pre>/)[1].split('\n')[0];
    const admin2 = new Client();
    await admin2.req('/admin/login');
    assert.equal((await admin2.req('/admin/login', { method: 'POST', form: { username: 'admin', password: pw } })).status, 401);
    assert.equal((await admin2.req('/admin/login', { method: 'POST', form: { username: 'admin', password: pw, code: recovery } })).status, 303); ok('2FA และรหัสกู้คืน');

    for (const p of ['/admin', '/admin/media', '/admin/users', '/admin/credits', '/admin/categories', '/admin/logs', '/admin/storage', '/admin/security', '/admin/settings']) {
      assert.equal((await admin.req(p)).status, 200, p);
    }
    ok('หน้าแอดมินครบทุกหน้า');
    r = await admin.req('/admin/backup', { method: 'POST' });
    assert.ok(fs.readdirSync(path.join(tmp, 'backups')).some((f) => f.startsWith('db-')));
    assert.ok(fs.readdirSync(path.join(tmp, 'backups', 'media')).length >= 2); ok('สำรองฐานข้อมูลและไฟล์');

    r = await admin.req('/admin/users');
    const uid = r.text_.match(/\/admin\/users\/(\d+)\/suspend/)[1];
    await admin.req(`/admin/users/${uid}/suspend`, { method: 'POST' });
    assert.equal((await user.req('/me')).status, 302); ok('ระงับบัญชีแล้ว session ถูกตัด');

    await admin.req(`/admin/media/${id}/delete`, { method: 'POST' });
    assert.equal((await guest.req(`/m/${id}`)).status, 404); ok('ลบสื่อ');

    let status = 0;
    const attacker = new Client(); await attacker.req('/login');
    for (let i = 0; i < 25 && status !== 403; i++) status = (await attacker.req('/login', { method: 'POST', form: { login: 'x', password: 'y' } })).status;
    assert.equal(status, 403); ok('Rate limit และบล็อก IP ผิดปกติ');
    console.log(`\nผ่านทั้งหมด ${passed} รายการ`);
  } catch (e) {
    console.error(log.slice(-4000));
    throw e;
  } finally {
    server.kill();
    clamd.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}
main().catch((e) => { console.error(e); process.exit(1); });
