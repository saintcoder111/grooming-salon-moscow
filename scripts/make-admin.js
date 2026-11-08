'use strict';
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const path = require('path');
const { ADMIN_EMAIL, ADMIN_PASSWORD } = process.env;
if (!ADMIN_EMAIL || !ADMIN_PASSWORD || ADMIN_PASSWORD.length < 12) {
  console.error('Задайте ADMIN_EMAIL и ADMIN_PASSWORD (от 12 символов)');
  process.exit(1);
}
const db = new Database(path.join(__dirname, '..', 'data', 'salon.db'));
db.prepare("INSERT INTO users (email, name, password_hash, role, consent_at) VALUES (?, 'Администратор', ?, 'admin', strftime('%s','now'))")
  .run(ADMIN_EMAIL.toLowerCase(), bcrypt.hashSync(ADMIN_PASSWORD, 12));
console.log('Админ создан');
