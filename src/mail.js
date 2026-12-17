'use strict';
const nodemailer = require('nodemailer');
const config = require('./config');
const transport = config.smtp ? nodemailer.createTransport(config.smtp) : null;

async function send(to, subject, text) {
  if (!transport) {
    console.log(`\n[MAIL - ยังไม่ได้ตั้งค่า SMTP]\nถึง: ${to}\nเรื่อง: ${subject}\n${text}\n`);
    return;
  }
  await transport.sendMail({ from: config.mailFrom, to, subject, text });
}
module.exports = { send };
