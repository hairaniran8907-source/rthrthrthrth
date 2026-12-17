# Media Vault

เว็บอัปโหลด จัดเก็บ รับชม และดาวน์โหลดวิดีโอ/เสียง ไม่มีโฆษณา
Node.js 22 + Express + SQLite + ffmpeg + ClamAV, HTTPS ด้วย Caddy

## Deploy ด้วย Docker (แนะนำ)
ต้องมี VPS (แนะนำ RAM 4GB ขึ้นไป เพราะ ClamAV ใช้หน่วยความจำมาก) โดเมนที่ชี้มาที่เซิร์ฟเวอร์ และเปิดพอร์ต 80/443

```bash
git clone https://github.com/<you>/media-vault.git && cd media-vault
cp .env.example .env && nano .env      # ตั้ง DOMAIN, SMTP, ADMIN_EMAIL
docker compose up -d --build
docker compose logs -f
```
**ทันทีที่เว็บขึ้น** เข้า `https://โดเมน/admin` ผู้ใช้ `admin` รหัส `45454toon`
เปลี่ยนรหัส แล้วเปิด 2FA ที่เมนู "ความปลอดภัย" (รหัสเริ่มต้นเป็นที่รู้กัน ใครเข้าก่อนก็ยึดบัญชีได้)

ClamAV ต้องดาวน์โหลดฐานข้อมูลไวรัสครั้งแรกหลายนาที ระหว่างนั้นไฟล์จะขึ้น "สแกนไม่สำเร็จ" ให้กด "สแกนใหม่"

## รันในเครื่อง
ต้องมี Node.js 22.13+ และ ffmpeg
```bash
npm ci
cp .env.example .env   # ตั้ง REQUIRE_SCAN=false และ DOMAIN ไม่ต้องแก้
npm start              # http://localhost:3000
npm test               # ทดสอบทั้งระบบ
```
ต้องเปิดเว็บด้วยที่อยู่ตรงกับ `BASE_URL` (เช่น localhost ไม่ใช่ 127.0.0.1) ไม่เช่นนั้นฟอร์มจะถูกปฏิเสธ
ถ้าไม่ตั้ง SMTP ลิงก์ยืนยันอีเมลจะแสดงใน log

## อัปขึ้น GitHub
```bash
git init && git add . && git commit -m "Media Vault" && git branch -M main
git remote add origin https://github.com/<you>/media-vault.git && git push -u origin main
```
GitHub Pages รันระบบนี้ไม่ได้ (ต้องมีเซิร์ฟเวอร์) ใช้ GitHub เก็บโค้ด แล้ว deploy บน VPS

## สำรองและกู้คืน
- สำรองอัตโนมัติวันละครั้ง หรือกดในแอดมิน หรือ `docker compose exec app npm run backup`
- เก็บฐานข้อมูล 14 ชุดล่าสุด ไฟล์สื่อคัดลอกเฉพาะไฟล์ใหม่ (ไฟล์ที่ลบจากเว็บยังอยู่ในชุดสำรอง)
- ตั้ง `BACKUP_PATH` เป็นดิสก์อื่น และคัดลอกออกนอกเซิร์ฟเวอร์เป็นระยะ (มี secret.key และแฮชรหัสผ่าน ต้องเก็บเป็นความลับ)
- กู้คืน: `docker compose stop app` → ใน volume data: แทน `vault.sqlite` ด้วยไฟล์ `db-*.sqlite` ที่เลือก, ลบ `vault.sqlite-wal`/`-shm`, คัดลอก `media/ thumbs/ secret.key` กลับ → `docker compose start app`

## ลืมรหัสแอดมิน
`docker compose exec app npm run reset-admin`

## ความปลอดภัยและข้อจำกัด
- มี: แฮชรหัสผ่าน scrypt, session ฝั่งเซิร์ฟเวอร์ + cookie HttpOnly/SameSite/Secure, CSRF token, CSP,
  SQL แบบ parameterized, escape HTML, rate limit, บล็อก IP ผิดปกติ, ตรวจ magic bytes + ffprobe, SHA-256 กันไฟล์ซ้ำ, activity log, แจ้งเตือนอีเมล
- **DDoS**: แอปป้องกันได้เฉพาะระดับคำขอ การโจมตีปริมาณมากต้องใช้บริการหน้าเว็บ (เช่น Cloudflare หรือของผู้ให้บริการโฮสต์)
  ตรวจเงื่อนไขการส่งวิดีโอผ่าน CDN ของผู้ให้บริการก่อน และถ้ามี proxy เพิ่มชั้น ต้องตั้ง trusted proxy ให้ได้ IP จริง
- **สแกนมัลแวร์**: ClamAV สแกนได้ไม่เกินประมาณ 2GB ไฟล์ใหญ่กว่านั้นแอดมินต้องยืนยันเอง และไม่มีตัวสแกนใดจับได้ 100%
- **ผู้ชมไม่จำกัด**: แอปไม่จำกัดจำนวนผู้ชม แต่แบนด์วิดท์และความแรงของโฮสต์จำกัดจริง
- ไม่มีการแปลงไฟล์ (transcode) แนะนำ MP4 (H.264/AAC), WebM, MP3 เพื่อให้เล่นได้ทุกเครื่อง
- rate limit เก็บในหน่วยความจำ ออกแบบสำหรับเซิร์ฟเวอร์ตัวเดียว

## ขยายระบบ
การเข้าถึงฐานข้อมูลอยู่ที่ `src/db.js` ไฟล์สื่อที่ `src/media.js` / `src/routes/serve.js`
เมื่อโตขึ้นย้ายเป็น PostgreSQL, S3, Redis และแยก worker ประมวลผลได้ (ต้องแก้โค้ดส่วนดังกล่าว)

## ติดตั้งแบบไม่มีค่าใช้จ่าย
ใช้ Oracle Cloud Always Free (เซิร์ฟเวอร์) + DuckDNS (โดเมน) + Gmail (ส่งอีเมล) เงื่อนไขฟรีเปลี่ยนได้ ตรวจก่อนสมัคร

1. สมัคร Oracle Cloud (ต้องใช้บัตรยืนยันตัวตน) อย่าอัปเกรดเป็น Pay As You Go
2. สร้าง VM แบบ Ampere A1: 2 OCPU / 12 GB, Ubuntu, boot volume ไม่เกินโควตา Always Free (รวม 200 GB)
3. เปิดพอร์ต 80 และ 443 ทั้งใน Security List ของ Oracle และไฟร์วอลล์ของ Ubuntu
4. ที่ duckdns.org สร้างชื่อ เช่น `myvault.duckdns.org` แล้วใส่ Public IP ของ VM
5. ติดตั้ง Docker (https://docs.docker.com/engine/install/ubuntu/) แล้วทำตามหัวข้อ Deploy ด้านบน
6. ใน `.env`:
```
DOMAIN=myvault.duckdns.org
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=you@gmail.com
SMTP_PASS=<App Password ของ Google ต้องเปิดยืนยันสองขั้นตอนก่อน>
MAIL_FROM="Media Vault <you@gmail.com>"
```
ข้อจำกัด: พื้นที่ดิสก์รวมกับระบบปฏิบัติการ, ชุดสำรองอยู่ดิสก์เดียวกัน (ควรดาวน์โหลดเก็บเอง), เครื่องที่ไม่มีการใช้งานอาจถูกเรียกคืน
