'use strict';
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const net = require('node:net');
const path = require('node:path');
const crypto = require('node:crypto');
const { execFile } = require('node:child_process');
const { promisify } = require('node:util');
const config = require('./config');
const { get, all, run } = require('./db');
const { alert, now } = require('./security');

const exec = promisify(execFile);
const mediaPath = (name) => path.join(config.dirs.media, path.basename(name));
const thumbPath = (id) => path.join(config.dirs.thumbs, `${path.basename(id)}.jpg`);

/* ตรวจชนิดไฟล์จาก magic bytes ไม่เชื่อนามสกุลหรือ Content-Type จากผู้ใช้ */
function sniff(b) {
  const s = (a, z) => b.subarray(a, z).toString('latin1');
  if (s(4, 8) === 'ftyp') {
    const brand = s(8, 12);
    if (/^M4[AB]/.test(brand)) return { ext: 'm4a', mime: 'audio/mp4', demux: 'mov' };
    if (brand === 'qt  ') return { ext: 'mov', mime: 'video/quicktime', demux: 'mov' };
    if (/^(heic|heix|mif1|avif)/.test(brand)) return null;
    return { ext: 'mp4', mime: 'video/mp4', demux: 'mov' };
  }
  if (b.length > 4 && b.readUInt32BE(0) === 0x1a45dfa3) {
    return s(0, 64).includes('webm') ? { ext: 'webm', mime: 'video/webm', demux: 'matroska' } : { ext: 'mkv', mime: 'video/x-matroska', demux: 'matroska' };
  }
  if (s(0, 4) === 'RIFF' && s(8, 12) === 'WAVE') return { ext: 'wav', mime: 'audio/wav', demux: 'wav' };
  if (s(0, 4) === 'OggS') return { ext: 'ogg', mime: 'audio/ogg', demux: 'ogg' };
  if (s(0, 4) === 'fLaC') return { ext: 'flac', mime: 'audio/flac', demux: 'flac' };
  if (b[0] === 0xff && (b[1] & 0xf6) === 0xf0) return { ext: 'aac', mime: 'audio/aac', demux: 'aac' };
  if (s(0, 3) === 'ID3' || (b[0] === 0xff && (b[1] & 0xe0) === 0xe0)) return { ext: 'mp3', mime: 'audio/mpeg', demux: 'mp3' };
  return null;
}

async function inspect(file) {
  const fh = await fsp.open(file, 'r');
  const head = Buffer.alloc(64);
  try { await fh.read(head, 0, 64, 0); } finally { await fh.close(); }
  const type = sniff(head);
  if (!type) return null;
  try {
    const { stdout } = await exec('ffprobe', ['-v', 'error', '-protocol_whitelist', 'file', '-f', type.demux,
      '-show_entries', 'format=duration:stream=codec_type:stream_disposition=attached_pic', '-of', 'json', file],
    { timeout: 120_000, maxBuffer: 4 * 1024 * 1024 });
    const info = JSON.parse(stdout);
    const streams = info.streams || [];
    const video = streams.some((s) => s.codec_type === 'video' && !s.disposition?.attached_pic);
    const audio = streams.some((s) => s.codec_type === 'audio');
    if (!video && !audio) return null;
    const kind = video ? 'video' : 'audio';
    let { mime } = type;
    if (!video) mime = mime.replace(/^video\//, 'audio/');
    return { ...type, mime, kind, duration: Number(info.format?.duration) || 0 };
  } catch (e) {
    if (e.code === 'ENOENT') throw new Error('ไม่พบ ffprobe กรุณาติดตั้ง ffmpeg');
    return null;
  }
}

async function makeThumb(file, id, meta) {
  if (meta.kind !== 'video') return false;
  try {
    await exec('ffmpeg', ['-v', 'error', '-y', '-protocol_whitelist', 'file', '-ss', String(Math.min(meta.duration / 4, 10)),
      '-f', meta.demux, '-i', file, '-frames:v', '1', '-vf', 'scale=640:-2', thumbPath(id)], { timeout: 120_000 });
    return fs.existsSync(thumbPath(id));
  } catch { return false; }
}

function hashFile(file) {
  return new Promise((resolve, reject) => {
    const h = crypto.createHash('sha256');
    fs.createReadStream(file).on('data', (d) => h.update(d)).on('error', reject).on('end', () => resolve(h.digest('hex')));
  });
}

/* สแกนมัลแวร์ผ่าน clamd (INSTREAM) → clean | infected | too_large | error | disabled */
function scanFile(file) {
  if (!config.clamHost) return Promise.resolve({ result: 'disabled' });
  return new Promise((resolve) => {
    const sock = net.connect(config.clamPort, config.clamHost);
    let reply = ''; let done = false;
    const input = fs.createReadStream(file, { highWaterMark: 64 * 1024 });
    const finish = (r) => { if (done) return; done = true; input.destroy(); sock.destroy(); resolve(r); };
    const parse = () => {
      if (/size limit exceeded|Limits\.Exceeded/i.test(reply)) return finish({ result: 'too_large' });
      const found = reply.match(/stream: (.+) FOUND/);
      if (found) return finish({ result: 'infected', signature: found[1] });
      finish({ result: /stream: OK/.test(reply) ? 'clean' : 'error' });
    };
    sock.setTimeout(30 * 60_000, () => finish({ result: 'error' }));
    sock.on('data', (d) => { reply += d.toString(); if (reply.includes('\0')) parse(); });
    sock.on('error', () => (reply ? parse() : finish({ result: 'error' })));
    sock.on('close', parse);
    sock.on('connect', () => {
      sock.write('zINSTREAM\0');
      input.on('data', (chunk) => {
        const len = Buffer.alloc(4);
        len.writeUInt32BE(chunk.length);
        sock.write(len);
        if (!sock.write(chunk)) { input.pause(); sock.once('drain', () => input.resume()); }
      });
      input.on('end', () => sock.write(Buffer.alloc(4)));
      input.on('error', () => finish({ result: 'error' }));
    });
  });
}

const reject = (id, scan, note) => run("UPDATE media SET status='rejected', scan=?, note=? WHERE id=?", scan, note, id);

async function removeFiles(m) {
  await fsp.rm(mediaPath(m.stored_name), { force: true });
  await fsp.rm(thumbPath(m.id), { force: true });
}

/* ตรวจไฟล์จริง → กันซ้ำ → สแกน → รออนุมัติ */
async function processMedia(id) {
  const m = get('SELECT * FROM media WHERE id=?', id);
  if (!m) return;
  const file = mediaPath(m.stored_name);
  const meta = await inspect(file);
  if (!meta) {
    reject(id, 'invalid', 'ไม่ใช่ไฟล์วิดีโอ/เสียงที่รองรับ หรือไฟล์เสียหาย');
    alert('invalid_file', `ไฟล์ปลอมหรือเสียหาย: ${m.orig_name} (ผู้ใช้ #${m.user_id})`);
    return removeFiles(m);
  }
  const sha256 = await hashFile(file);
  const dup = get("SELECT id FROM media WHERE sha256=? AND id<>? AND status<>'rejected'", sha256, id);
  // บันทึก hash ทันทีแบบ synchronous เพื่อกันการอัปโหลดซ้ำพร้อมกัน
  if (dup) { reject(id, 'duplicate', 'ไฟล์นี้มีอยู่ในระบบแล้ว'); return removeFiles(m); }
  run('UPDATE media SET sha256=?, ext=?, mime=?, kind=?, duration=? WHERE id=?', sha256, meta.ext, meta.mime, meta.kind, meta.duration, id);
  const scan = await scanFile(file);
  if (scan.result === 'infected') {
    reject(id, 'infected', `พบมัลแวร์: ${scan.signature}`);
    alert('malware', `พบมัลแวร์ ${scan.signature} ใน ${m.orig_name} (ผู้ใช้ #${m.user_id})`);
    return removeFiles(m);
  }
  const thumb = await makeThumb(file, id, meta);
  if (scan.result === 'error') alert('scanner', `สแกนไฟล์ไม่สำเร็จ: ${m.orig_name} ตรวจสอบบริการ ClamAV`);
  run("UPDATE media SET status='pending', scan=?, has_thumb=? WHERE id=?", scan.result, thumb ? 1 : 0, id);
  if (m.auto_publish && canApprove({ scan: scan.result }, false)) approve(id);
}

// too_large: แอดมินยืนยันเองได้ | error/waiting: ต้องสแกนใหม่
function canApprove(m, override) {
  if (m.scan === 'clean') return true;
  if (!config.requireScan && ['disabled', 'error', 'too_large'].includes(m.scan)) return true;
  return m.scan === 'too_large' && override;
}
const approve = (id) => run("UPDATE media SET status='approved', note='', published_at=? WHERE id=?", now(), id);

let chain = Promise.resolve();
function enqueue(id) {
  chain = chain.then(() => processMedia(id)).catch((e) => {
    console.error(e);
    run("UPDATE media SET status='pending', scan='error', note=? WHERE id=?", e.message.slice(0, 200), id);
    alert('processing', `ประมวลผลไฟล์ ${id} ไม่สำเร็จ: ${e.message}`);
  });
}
const resume = () => all("SELECT id FROM media WHERE status='processing'").forEach((m) => enqueue(m.id));

module.exports = { sniff, inspect, mediaPath, thumbPath, enqueue, resume, canApprove, approve, removeFiles };
