'use strict';
require('dotenv').config();
const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const path = require('path');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');

const app = express();
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL && !/localhost|127\.0\.0\.1/.test(process.env.DATABASE_URL)
    ? { rejectUnauthorized: false } : false,
  max: 10,
  idleTimeoutMillis: 30000
});
const SESSION_DAYS = 365;
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '1mb' }));
app.use('/api/auth', rateLimit({ windowMs: 15 * 60 * 1000, limit: 30, standardHeaders: 'draft-7', legacyHeaders: false }));
app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));

async function initDb() {
  const sql = [
    'CREATE TABLE IF NOT EXISTS users (id BIGSERIAL PRIMARY KEY, username VARCHAR(30) NOT NULL UNIQUE, password_hash TEXT NOT NULL, avatar_url TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());',
    'CREATE TABLE IF NOT EXISTS sessions (id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE, token_hash CHAR(64) NOT NULL UNIQUE, expires_at TIMESTAMPTZ NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());',
    'CREATE INDEX IF NOT EXISTS sessions_expires_idx ON sessions(expires_at);',
    'CREATE TABLE IF NOT EXISTS posts (id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE, video_url TEXT NOT NULL, cloudinary_public_id TEXT, duration REAL NOT NULL CHECK (duration >= 2 AND duration <= 30), caption TEXT NOT NULL DEFAULT \'\', stunt BOOLEAN NOT NULL DEFAULT FALSE, ai BOOLEAN NOT NULL DEFAULT FALSE, sensitive BOOLEAN NOT NULL DEFAULT FALSE, views INTEGER NOT NULL DEFAULT 0, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());',
    'CREATE INDEX IF NOT EXISTS posts_created_idx ON posts(created_at DESC);',
    'CREATE TABLE IF NOT EXISTS likes (user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE, post_id BIGINT NOT NULL REFERENCES posts(id) ON DELETE CASCADE, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), PRIMARY KEY(user_id, post_id));',
    'CREATE TABLE IF NOT EXISTS comments (id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE, post_id BIGINT NOT NULL REFERENCES posts(id) ON DELETE CASCADE, text VARCHAR(1000) NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW());',
    'CREATE INDEX IF NOT EXISTS comments_post_idx ON comments(post_id, created_at);',
    'CREATE TABLE IF NOT EXISTS follows (follower_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE, following_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), PRIMARY KEY(follower_id, following_id), CHECK (follower_id <> following_id));'
  ].join(' ');
  await pool.query(sql);
}

const hashToken = token => crypto.createHash('sha256').update(token).digest('hex');
function makeToken() { return crypto.randomBytes(48).toString('base64url'); }
function cleanUsername(v) { return String(v || '').trim().replace(/^@/, '').toLowerCase(); }
function validUsername(v) { return /^[a-z0-9_]{3,30}$/.test(v); }
function publicUser(u) { return { id: Number(u.id), username: u.username, avatarUrl: u.avatar_url || null }; }

async function createSession(userId) {
  const token = makeToken();
  await pool.query(
    "INSERT INTO sessions(user_id, token_hash, expires_at) VALUES($1,$2,NOW()+($3::text || ' days')::interval)",
    [userId, hashToken(token), String(SESSION_DAYS)]
  );
  return token;
}

async function auth(req, res, next) {
  try {
    const raw = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    if (!raw) return res.status(401).json({ error: 'Требуется вход в аккаунт.' });
    const result = await pool.query(
      'SELECT u.id,u.username,u.avatar_url FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>NOW()',
      [hashToken(raw)]
    );
    if (!result.rowCount) return res.status(401).json({ error: 'Сессия истекла. Войдите снова.' });
    req.user = publicUser(result.rows[0]);
    req.tokenHash = hashToken(raw);
    next();
  } catch (e) { next(e); }
}
function asyncRoute(fn) { return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next); }

app.get('/api/health', (req, res) => res.json({ ok: true }));

app.post('/api/auth/register', asyncRoute(async (req, res) => {
  const username = cleanUsername(req.body.username);
  const password = String(req.body.password || '');
  const avatarUrl = req.body.avatarUrl || null;
  if (!validUsername(username)) return res.status(400).json({ error: 'Username: 3–30 символов, латинские буквы, цифры и _.' });
  if (password.length < 8 || password.length > 200) return res.status(400).json({ error: 'Пароль должен содержать от 8 до 200 символов.' });
  if (avatarUrl && !/^https:\/\/res\.cloudinary\.com\//.test(avatarUrl)) return res.status(400).json({ error: 'Аватар должен быть загружен в Cloudinary.' });
  const passwordHash = await bcrypt.hash(password, 12);
  let result;
  try {
    result = await pool.query('INSERT INTO users(username,password_hash,avatar_url) VALUES($1,$2,$3) RETURNING id,username,avatar_url', [username, passwordHash, avatarUrl]);
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'Этот username уже занят.' });
    throw e;
  }
  const token = await createSession(result.rows[0].id);
  res.status(201).json({ token, user: publicUser(result.rows[0]), expiresInDays: SESSION_DAYS });
}));

app.post('/api/auth/login', asyncRoute(async (req, res) => {
  const username = cleanUsername(req.body.username);
  const password = String(req.body.password || '');
  const r = await pool.query('SELECT id,username,password_hash,avatar_url FROM users WHERE username=$1', [username]);
  if (!r.rowCount || !(await bcrypt.compare(password, r.rows[0].password_hash))) return res.status(401).json({ error: 'Неверный username или пароль.' });
  const token = await createSession(r.rows[0].id);
  res.json({ token, user: publicUser(r.rows[0]), expiresInDays: SESSION_DAYS });
}));

app.get('/api/me', auth, (req, res) => res.json({ user: req.user }));
app.post('/api/auth/logout', auth, asyncRoute(async (req, res) => {
  await pool.query('DELETE FROM sessions WHERE token_hash=$1', [req.tokenHash]);
  res.json({ ok: true });
}));

app.get('/api/posts', auth, asyncRoute(async (req, res) => {
  const mode = req.query.feed === 'following' ? 'following' : 'all';
  const joinFollow = mode === 'following' ? 'JOIN follows f ON f.following_id=p.user_id AND f.follower_id=$1' : '';
  const sql = 'SELECT p.id,p.user_id,p.video_url,p.duration,p.caption,p.stunt,p.ai,p.sensitive,p.views,p.created_at,u.username,u.avatar_url,(SELECT COUNT(*)::int FROM likes l WHERE l.post_id=p.id) AS likes,(SELECT COUNT(*)::int FROM comments c WHERE c.post_id=p.id) AS comments,EXISTS(SELECT 1 FROM likes l WHERE l.post_id=p.id AND l.user_id=$1) AS liked FROM posts p JOIN users u ON u.id=p.user_id ' + joinFollow + ' ORDER BY p.created_at DESC LIMIT 200';
  const r = await pool.query(sql, [req.user.id]);
  res.json({ posts: r.rows.map(p => ({ id: Number(p.id), authorId: Number(p.user_id), username: p.username, avatarUrl: p.avatar_url, videoUrl: p.video_url, duration: p.duration, caption: p.caption, stunt: p.stunt, ai: p.ai, sensitive: p.sensitive, views: p.views, likes: p.likes, comments: p.comments, liked: p.liked, createdAt: p.created_at })) });
}));

app.post('/api/posts', auth, asyncRoute(async (req, res) => {
  const { videoUrl, publicId, duration, caption = '', stunt = false, ai = false, sensitive = false } = req.body;
  const seconds = Number(duration);
  if (!/^https:\/\/res\.cloudinary\.com\/.+\/video\/upload\//.test(String(videoUrl || ''))) return res.status(400).json({ error: 'Нужна действительная ссылка на видео из Cloudinary.' });
  if (!Number.isFinite(seconds) || seconds < 2 || seconds > 30) return res.status(400).json({ error: 'Длительность видео должна быть от 2 до 30 секунд.' });
  if (String(caption).length > 2000) return res.status(400).json({ error: 'Описание слишком длинное (максимум 2000 символов).' });
  const r = await pool.query('INSERT INTO posts(user_id,video_url,cloudinary_public_id,duration,caption,stunt,ai,sensitive) VALUES($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id', [req.user.id, videoUrl, publicId || null, seconds, String(caption), !!stunt, !!ai, !!sensitive]);
  res.status(201).json({ id: Number(r.rows[0].id) });
}));

app.post('/api/posts/:id/like', auth, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id)) return res.status(400).json({ error: 'Некорректная публикация.' });
  const exists = await pool.query('SELECT 1 FROM posts WHERE id=$1', [id]);
  if (!exists.rowCount) return res.status(404).json({ error: 'Видео не найдено.' });
  const found = await pool.query('SELECT 1 FROM likes WHERE user_id=$1 AND post_id=$2', [req.user.id, id]);
  if (found.rowCount) await pool.query('DELETE FROM likes WHERE user_id=$1 AND post_id=$2', [req.user.id, id]);
  else await pool.query('INSERT INTO likes(user_id,post_id) VALUES($1,$2) ON CONFLICT DO NOTHING', [req.user.id, id]);
  const count = await pool.query('SELECT COUNT(*)::int AS n FROM likes WHERE post_id=$1', [id]);
  res.json({ liked: !found.rowCount, likes: count.rows[0].n });
}));

app.get('/api/posts/:id/comments', auth, asyncRoute(async (req, res) => {
  const r = await pool.query('SELECT c.id,c.text,c.created_at,u.username,u.avatar_url FROM comments c JOIN users u ON u.id=c.user_id WHERE c.post_id=$1 ORDER BY c.created_at ASC LIMIT 500', [req.params.id]);
  res.json({ comments: r.rows.map(c => ({ id: Number(c.id), text: c.text, createdAt: c.created_at, username: c.username, avatarUrl: c.avatar_url })) });
}));

app.post('/api/posts/:id/comments', auth, asyncRoute(async (req, res) => {
  const text = String(req.body.text || '').trim();
  if (!text || text.length > 1000) return res.status(400).json({ error: 'Комментарий должен содержать от 1 до 1000 символов.' });
  const r = await pool.query('INSERT INTO comments(user_id,post_id,text) VALUES($1,$2,$3) RETURNING id', [req.user.id, req.params.id, text]);
  res.status(201).json({ id: Number(r.rows[0].id) });
}));

app.post('/api/users/:id/follow', auth, asyncRoute(async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isSafeInteger(id) || id === req.user.id) return res.status(400).json({ error: 'Нельзя подписаться на этот аккаунт.' });
  const target = await pool.query('SELECT id FROM users WHERE id=$1', [id]);
  if (!target.rowCount) return res.status(404).json({ error: 'Пользователь не найден.' });
  const f = await pool.query('SELECT 1 FROM follows WHERE follower_id=$1 AND following_id=$2', [req.user.id, id]);
  if (f.rowCount) await pool.query('DELETE FROM follows WHERE follower_id=$1 AND following_id=$2', [req.user.id, id]);
  else await pool.query('INSERT INTO follows(follower_id,following_id) VALUES($1,$2) ON CONFLICT DO NOTHING', [req.user.id, id]);
  res.json({ following: !f.rowCount });
}));

app.get('/api/search', auth, asyncRoute(async (req, res) => {
  const q = String(req.query.q || '').trim().replace(/^@/, '').slice(0, 100);
  if (!q) return res.json({ posts: [] });
  const r = await pool.query('SELECT p.id,p.user_id,p.video_url,p.caption,p.created_at,u.username,u.avatar_url,(SELECT COUNT(*)::int FROM likes l WHERE l.post_id=p.id) likes,(SELECT COUNT(*)::int FROM comments c WHERE c.post_id=p.id) comments,EXISTS(SELECT 1 FROM likes l WHERE l.post_id=p.id AND l.user_id=$2) liked FROM posts p JOIN users u ON u.id=p.user_id WHERE p.caption ILIKE $1 OR u.username ILIKE $1 ORDER BY p.created_at DESC LIMIT 100', ['%' + q + '%', req.user.id]);
  res.json({ posts: r.rows.map(p => ({ id: Number(p.id), authorId: Number(p.user_id), username: p.username, avatarUrl: p.avatar_url, videoUrl: p.video_url, caption: p.caption, likes: p.likes, comments: p.comments, liked: p.liked, createdAt: p.created_at })) });
}));

app.use((err, req, res, next) => { console.error(err); res.status(500).json({ error: 'Внутренняя ошибка сервера.' }); });
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'index.html')));

const port = process.env.PORT || 3000;
initDb().then(() => app.listen(port, () => console.log('BeatSnap listening on ' + port))).catch(err => { console.error('Database initialization failed:', err); process.exit(1); });
