'use strict';
require('../src/backup').backup().then((r) => console.log(`สำรองแล้ว: ${r.dbFile} (ไฟล์สื่อใหม่ ${r.copied})`)).catch((e) => { console.error(e); process.exit(1); });
