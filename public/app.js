'use strict';
const csrf = document.querySelector('meta[name=csrf]').content;

document.addEventListener('submit', async (e) => {
  const f = e.target;
  if (f.dataset.confirm && !window.confirm(f.dataset.confirm)) { e.preventDefault(); return; }
  if (f.classList.contains('like')) {
    e.preventDefault();
    const res = await fetch(f.action, { method: 'POST', headers: { 'X-CSRF-Token': csrf, Accept: 'application/json' } });
    if (!res.ok) return;
    const { liked, count } = await res.json();
    const b = f.querySelector('button');
    b.classList.toggle('on', liked);
    b.setAttribute('aria-pressed', liked);
    b.querySelector('span').textContent = count;
  }
});

/* อัปโหลดแบบแบ่งชิ้น เน็ตหลุดแล้วเลือกไฟล์เดิมเพื่อต่อได้ */
const up = document.getElementById('upload');
if (up) {
  const bar = up.querySelector('progress');
  const status = up.querySelector('.status');
  const base = up.dataset.base;
  const chunk = Number(up.dataset.chunk);
  const store = {
    get: (k) => { try { return localStorage.getItem(k); } catch { return null; } },
    set: (k, v) => { try { localStorage.setItem(k, v); } catch { /* ใช้งานต่อได้ */ } },
    del: (k) => { try { localStorage.removeItem(k); } catch { /* ignore */ } },
  };
  const api = async (url, options = {}) => {
    const res = await fetch(url, { ...options, headers: { 'X-CSRF-Token': csrf, ...options.headers } });
    const data = await res.json().catch(() => ({}));
    if (!res.ok && !(res.status === 409 && 'offset' in data)) throw new Error(data.error || `ผิดพลาด (${res.status})`);
    return data;
  };
  up.addEventListener('submit', async (e) => {
    e.preventDefault();
    const fields = new FormData(up);
    const file = fields.get('file');
    fields.delete('file');
    const key = `up:${base}:${file.name}:${file.size}:${file.lastModified}`;
    const button = up.querySelector('button');
    button.disabled = true; bar.hidden = false;
    try {
      let id = store.get(key);
      let offset = 0;
      if (id) {
        try { ({ offset } = await api(`${base}/${id}`)); status.textContent = 'ต่อจากรายการเดิม (ใช้ข้อมูลที่กรอกครั้งแรก)'; } catch { id = null; }
      }
      if (!id) {
        ({ id } = await api(base, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ...Object.fromEntries(fields), size: file.size, filename: file.name }) }));
        store.set(key, id);
      }
      let failures = 0;
      while (offset < file.size) {
        try {
          ({ offset } = await api(`${base}/${id}?offset=${offset}`, { method: 'PUT', headers: { 'Content-Type': 'application/octet-stream' }, body: file.slice(offset, offset + chunk) }));
          failures = 0;
        } catch (err) {
          if (++failures > 5) throw err;
          await new Promise((r) => setTimeout(r, 2000 * failures));
          ({ offset } = await api(`${base}/${id}`));
        }
        bar.value = (offset / file.size) * 100;
        status.textContent = `อัปโหลด ${bar.value.toFixed(0)}%`;
      }
      const done = await api(`${base}/${id}/complete`, { method: 'POST' });
      store.del(key);
      window.location.assign(done.redirect);
    } catch (err) {
      status.textContent = `${err.message} — กดอัปโหลดอีกครั้งเพื่อลองต่อ`;
      button.disabled = false;
    }
  });
}
