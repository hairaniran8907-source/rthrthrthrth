'use strict';
// กู้บัญชีแอดมิน: ตั้งรหัสชั่วคราวแบบสุ่ม ปิด 2FA และบังคับเปลี่ยนรหัส
const { run } = require('../src/db');
const sec = require('../src/security');
(async () => {
  const pw = sec.random(15);
  const r = run("UPDATE users SET password_hash=?, must_change=1, totp_secret=NULL, recovery=NULL WHERE role='admin'", await sec.hashPassword(pw));
  run("DELETE FROM sessions WHERE scope='admin'");
  run('DELETE FROM bans');
  console.log(r.changes ? `รหัสผ่านชั่วคราวของ admin: ${pw}` : 'ไม่พบบัญชีแอดมิน (เริ่มเซิร์ฟเวอร์หนึ่งครั้งก่อน)');
  process.exit(0);
})();
