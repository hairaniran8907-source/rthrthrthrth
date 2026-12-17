'use strict';
const { run } = require('../db');
const { mediaPath, thumbPath } = require('../media');

function sendMedia(req, res, m, download) {
  const headers = { 'Content-Type': m.mime || 'application/octet-stream', 'Content-Security-Policy': "default-src 'none'; sandbox", 'Cache-Control': 'private, no-cache' };
  if (download) {
    const name = `${m.title.replace(/[\x00-\x1f\\/:*?"<>|]/g, '_').slice(0, 100)}.${m.ext || 'bin'}`;
    headers['Content-Disposition'] = `attachment; filename="media-${m.id}.${m.ext || 'bin'}"; filename*=UTF-8''${encodeURIComponent(name).replace(/['()*]/g, (c) => `%${c.charCodeAt(0).toString(16)}`)}`;
    if (!req.headers.range && req.method === 'GET') run('UPDATE media SET downloads=downloads+1 WHERE id=?', m.id);
  }
  res.sendFile(mediaPath(m.stored_name), { headers, dotfiles: 'allow', cacheControl: false }, (e) => {
    if (e && !res.headersSent) res.sendStatus(e.status || 404);
  });
}
function sendThumb(res, m) {
  res.sendFile(thumbPath(m.id), { headers: { 'Cache-Control': 'private, max-age=300' }, dotfiles: 'allow', cacheControl: false }, (e) => {
    if (e && !res.headersSent) res.sendStatus(404);
  });
}
module.exports = { sendMedia, sendThumb };
