'use strict';
const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const Database = require('better-sqlite3');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

// Secure для cookie включён всегда, кроме явного NODE_ENV=development
const SECURE_COOKIES = process.env.NODE_ENV !== 'development';
// Сколько прокси стоит перед сервером. 0 = прямое подключение, заголовку X-Forwarded-For не верим
const TRUST_PROXY_HOPS = Number.parseInt(process.env.TRUST_PROXY_HOPS || '0', 10);

fs.mkdirSync(path.join(__dirname, 'data'), { recursive: true });
const db = new Database(path.join(__dirname, 'data', 'salon.db'));
db.pragma('journal_mode = WAL');
db.exec(fs.readFileSync(path.join(__dirname, 'db', 'schema.sql'), 'utf8'));

const SERVICES = ['Комплексный груминг', 'Гигиеническая стрижка', 'Купание и сушка', 'Тримминг', 'Стрижка когтей'];
const MAX_FAILS = 5, LOCK_SEC = 15 * 60, SESSION_SEC = 7 * 24 * 3600, MAX_PETS = 10, MAX_ACTIVE_APPTS = 10;
const now = () => Math.floor(Date.now() / 1000);
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const DUMMY_HASH = bcrypt.hashSync('dummy-password', 12);

const app = express();
app.disable('x-powered-by');
if (Number.isInteger(TRUST_PROXY_HOPS) && TRUST_PROXY_HOPS > 0) app.set('trust proxy', TRUST_PROXY_HOPS);
app.use(helmet());
app.use(express.json({ limit: '10kb' }));

// Защита от подделки запросов: изменяющие запросы только с нашего сайта и только JSON
app.use('/api', (req, res, next) => {
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method)) {
    const origin = req.get('origin');
    if (origin) {
      let host = '';
      try { host = new URL(origin).host; } catch (e) { host = ''; }
      if (host !== req.get('host')) return res.status(403).json({ error: 'Запрещено' });
    }
    if (req.method !== 'DELETE' && !req.is('application/json')) return res.status(415).json({ error: 'Нужен JSON' });
  }
  next();
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false,
  message: { error: 'Слишком много попыток. Подождите 15 минут.' },
});

// Express 4 сам не ловит ошибки в async-обработчиках, поэтому передаём их дальше вручную
const wrap = (fn) => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);

function parseCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach((p) => {
    const i = p.indexOf('=');
    if (i > 0) out[p.slice(0, i).trim()] = decodeURIComponent(p.slice(i + 1).trim());
  });
  return out;
}
function startSession(res, userId) {
  const token = crypto.randomBytes(32).toString('hex');
  db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?,?,?)').run(sha(token), userId, now() + SESSION_SEC);
  res.setHeader('Set-Cookie', `sid=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_SEC}${SECURE_COOKIES ? '; Secure' : ''}`);
}
function auth(req, res, next) {
  const token = parseCookies(req).sid;
  if (!token) return res.status(401).json({ error: 'Войдите в аккаунт' });
  const row = db.prepare(`SELECT u.id, u.email, u.name, u.role FROM sessions s JOIN users u ON u.id = s.user_id
                          WHERE s.token_hash = ? AND s.expires_at > ?`).get(sha(token), now());
  if (!row) return res.status(401).json({ error: 'Войдите в аккаунт' });
  req.user = row;
  next();
}
const adminOnly = (req, res, next) => (req.user.role === 'admin' ? next() : res.status(403).json({ error: 'Нет прав' }));

const str = (v, max) => (typeof v === 'string' ? v.trim().slice(0, max) : '');
const validEmail = (e) => /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e) && e.length <= 254;

app.post('/api/register', authLimiter, wrap(async (req, res) => {
  const email = str(req.body.email, 254).toLowerCase(), name = str(req.body.name, 80), phone = str(req.body.phone, 20);
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  if (!validEmail(email) || !name || password.length < 10 || password.length > 128)
    return res.status(400).json({ error: 'Проверьте поля. Пароль: от 10 символов.' });
  if (req.body.consent !== true) return res.status(400).json({ error: 'Нужно согласие на обработку персональных данных' });
  const hash = await bcrypt.hash(password, 12);
  try {
    const r = db.prepare('INSERT INTO users (email, name, phone, password_hash, consent_at) VALUES (?,?,?,?,?)').run(email, name, phone, hash, now());
    startSession(res, r.lastInsertRowid);
    res.status(201).json({ ok: true });
  } catch (e) {
    res.status(409).json({ error: 'Не удалось зарегистрироваться. Возможно, e-mail уже занят.' });
  }
}));

app.post('/api/login', authLimiter, wrap(async (req, res) => {
  const email = str(req.body.email, 254).toLowerCase();
  const password = typeof req.body.password === 'string' ? req.body.password.slice(0, 128) : '';
  const u = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
  const fail = () => res.status(401).json({ error: 'Неверный e-mail или пароль' });
  if (!u) { await bcrypt.compare(password, DUMMY_HASH); return fail(); }
  if (u.locked_until > now()) return res.status(429).json({ error: 'Аккаунт временно заблокирован. Попробуйте позже.' });
  const ok = await bcrypt.compare(password, u.password_hash);
  if (!ok) {
    const fails = u.failed_logins + 1;
    db.prepare('UPDATE users SET failed_logins = ?, locked_until = ? WHERE id = ?')
      .run(fails >= MAX_FAILS ? 0 : fails, fails >= MAX_FAILS ? now() + LOCK_SEC : 0, u.id);
    return fail();
  }
  db.prepare('UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?').run(u.id);
  startSession(res, u.id);
  res.json({ ok: true });
}));

app.post('/api/logout', auth, (req, res) => {
  db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(sha(parseCookies(req).sid));
  res.setHeader('Set-Cookie', 'sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');
  res.json({ ok: true });
});

app.get('/api/me', auth, (req, res) => res.json(req.user));
app.get('/api/services', (req, res) => res.json(SERVICES));

// Питомцы: везде проверяем, что запись принадлежит текущему пользователю
app.get('/api/pets', auth, (req, res) => res.json(db.prepare('SELECT id, name, kind, breed FROM pets WHERE user_id = ?').all(req.user.id)));
app.post('/api/pets', auth, (req, res) => {
  const name = str(req.body.name, 40), breed = str(req.body.breed, 60), kind = req.body.kind;
  if (!name || !['dog', 'cat'].includes(kind)) return res.status(400).json({ error: 'Проверьте поля' });
  const n = db.prepare('SELECT COUNT(*) AS c FROM pets WHERE user_id = ?').get(req.user.id).c;
  if (n >= MAX_PETS) return res.status(429).json({ error: 'Слишком много питомцев в профиле' });
  const r = db.prepare('INSERT INTO pets (user_id, name, kind, breed) VALUES (?,?,?,?)').run(req.user.id, name, kind, breed);
  res.status(201).json({ id: r.lastInsertRowid });
});
app.delete('/api/pets/:id', auth, (req, res) => {
  const r = db.prepare('DELETE FROM pets WHERE id = ? AND user_id = ?').run(Number(req.params.id), req.user.id);
  r.changes ? res.json({ ok: true }) : res.status(404).json({ error: 'Не найдено' });
});

// Записи
app.get('/api/appointments', auth, (req, res) => res.json(db.prepare(
  `SELECT a.id, a.service, a.starts_at, a.status, p.name AS pet FROM appointments a JOIN pets p ON p.id = a.pet_id
   WHERE a.user_id = ? ORDER BY a.starts_at`).all(req.user.id)));
app.post('/api/appointments', auth, (req, res) => {
  const petId = Number(req.body.pet_id), service = req.body.service, when = str(req.body.starts_at, 30);
  const t = Date.parse(when);
  if (!SERVICES.includes(service) || Number.isNaN(t) || t < Date.now()) return res.status(400).json({ error: 'Проверьте услугу и дату' });
  const pet = db.prepare('SELECT id FROM pets WHERE id = ? AND user_id = ?').get(petId, req.user.id);
  if (!pet) return res.status(404).json({ error: 'Питомец не найден' });
  const n = db.prepare("SELECT COUNT(*) AS c FROM appointments WHERE user_id = ? AND status != 'cancelled'").get(req.user.id).c;
  if (n >= MAX_ACTIVE_APPTS) return res.status(429).json({ error: 'Слишком много активных записей' });
  const r = db.prepare('INSERT INTO appointments (user_id, pet_id, service, starts_at) VALUES (?,?,?,?)').run(req.user.id, pet.id, service, new Date(t).toISOString());
  res.status(201).json({ id: r.lastInsertRowid });
});
app.delete('/api/appointments/:id', auth, (req, res) => {
  const r = db.prepare("UPDATE appointments SET status = 'cancelled' WHERE id = ? AND user_id = ?").run(Number(req.params.id), req.user.id);
  r.changes ? res.json({ ok: true }) : res.status(404).json({ error: 'Не найдено' });
});

// Админ: права проверяются на сервере
app.get('/api/admin/appointments', auth, adminOnly, (req, res) => res.json(db.prepare(
  `SELECT a.id, a.service, a.starts_at, a.status, u.name AS client, u.phone FROM appointments a JOIN users u ON u.id = a.user_id ORDER BY a.starts_at`).all()));
app.patch('/api/admin/appointments/:id', auth, adminOnly, (req, res) => {
  if (!['new', 'confirmed', 'cancelled'].includes(req.body.status)) return res.status(400).json({ error: 'Неверный статус' });
  db.prepare('UPDATE appointments SET status = ? WHERE id = ?').run(req.body.status, Number(req.params.id));
  res.json({ ok: true });
});

// Удаление аккаунта и всех данных по просьбе пользователя
app.delete('/api/me', auth, (req, res) => {
  db.prepare('DELETE FROM users WHERE id = ?').run(req.user.id);
  res.setHeader('Set-Cookie', 'sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');
  res.json({ ok: true });
});

app.use(express.static(path.join(__dirname, 'public')));
app.use((err, req, res, next) => { console.error(err.message); res.status(500).json({ error: 'Ошибка сервера' }); });
app.listen(process.env.PORT || 3000, () => console.log('Сайт запущен'));
