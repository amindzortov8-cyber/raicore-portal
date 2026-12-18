require('dotenv').config();
const express = require('express');
const session = require('express-session');
const SQLiteStore = require('connect-sqlite3')(session);
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const multer = require('multer');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ROOT = __dirname;
const PORT = Number(process.env.PORT || 3000);
const DATA_DIR = path.join(ROOT, 'data');
const BACKUP_DIR = path.join(ROOT, 'backups');
const UPLOAD_DIR = path.join(ROOT, 'public', 'uploads');
for (const d of [DATA_DIR, BACKUP_DIR, UPLOAD_DIR]) fs.mkdirSync(d, { recursive: true });
if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
  console.error('SESSION_SECRET отсутствует или короче 32 символов. Скопируйте .env.example в .env и задайте секрет.');
  process.exit(1);
}
const db = new Database(path.join(DATA_DIR, 'raicore.sqlite'));
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.exec(`
CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('owner','admin')), created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS items (id TEXT PRIMARY KEY, type TEXT NOT NULL CHECK(type IN ('rule','document')), category TEXT NOT NULL, number TEXT DEFAULT '', title TEXT NOT NULL, body TEXT NOT NULL, punishment TEXT DEFAULT '', updated_at TEXT, sort_order INTEGER NOT NULL DEFAULT 0, image TEXT);
CREATE TABLE IF NOT EXISTS categories (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, sort_order INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
`);
const seed = JSON.parse(fs.readFileSync(path.join(DATA_DIR, 'seed.json'), 'utf8'));
if (db.prepare('SELECT COUNT(*) n FROM items').get().n === 0) {
  const ins = db.prepare('INSERT INTO items(id,type,category,number,title,body,punishment,updated_at,sort_order,image) VALUES(@id,@type,@category,@number,@title,@body,@punishment,@updatedAt,@sortOrder,@image)');
  const tx = db.transaction(() => {
    seed.items.forEach((x, i) => ins.run({ ...x, updatedAt: x.updatedAt || null, sortOrder: i, image: x.image || null }));
    seed.categories.forEach((name, i) => db.prepare('INSERT OR IGNORE INTO categories(name,sort_order) VALUES(?,?)').run(name, i));
    Object.entries(seed.settings).forEach(([k, v]) => db.prepare('INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)').run(k, JSON.stringify(v)));
  }); tx();
}
// Create the first owner from private environment variables only; never ship credentials in source files.
if (process.env.OWNER_EMAIL && process.env.OWNER_PASSWORD && db.prepare("SELECT COUNT(*) n FROM users WHERE role='owner'").get().n === 0) {
  const email = process.env.OWNER_EMAIL.trim().toLowerCase();
  if (!email.includes('@') || process.env.OWNER_PASSWORD.length < 12) {
    console.error('Для первичного владельца нужен корректный OWNER_EMAIL и OWNER_PASSWORD длиной не менее 12 символов.'); process.exit(1);
  }
  db.prepare("INSERT INTO users(email,password_hash,role) VALUES(?,?,'owner')").run(email, bcrypt.hashSync(process.env.OWNER_PASSWORD, 12));
  console.log(`Создан владелец: ${email}`);
}
const app = express();
app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], scriptSrc: ["'self'"], styleSrc: ["'self'", "'unsafe-inline'", 'https://fonts.googleapis.com'], fontSrc: ["'self'", 'https://fonts.gstatic.com', 'data:'], imgSrc: ["'self'", 'data:'], connectSrc: ["'self'"], objectSrc: ["'none'"], upgradeInsecureRequests: null } } }));
app.use(express.json({ limit: '2mb' }));
app.use(session({
  store: new SQLiteStore({ db: 'sessions.sqlite', dir: DATA_DIR }),
  secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'strict', secure: process.env.NODE_ENV === 'production', maxAge: 8 * 60 * 60 * 1000 }
}));
app.use(express.static(path.join(ROOT, 'public'), { extensions: ['html'] }));
const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false, message: { error: 'Слишком много попыток. Попробуйте позже.' } });
const upload = multer({ storage: multer.diskStorage({ destination: UPLOAD_DIR, filename: (_r, f, cb) => { const ext = ({'image/png':'.png','image/jpeg':'.jpg','image/webp':'.webp','image/gif':'.gif'})[f.mimetype] || '.img'; cb(null, crypto.randomUUID() + ext); } }), limits: { fileSize: 3 * 1024 * 1024 }, fileFilter: (_r, f, cb) => cb(null, /^image\/(png|jpeg|webp|gif)$/.test(f.mimetype)) });
function csrf(req, res, next) {
  const token = req.get('x-csrf-token');
  if (!req.session.csrfToken || token !== req.session.csrfToken) return res.status(403).json({ error: 'Проверка безопасности не пройдена. Обновите страницу.' });
  next();
}
function auth(req, res, next) { if (!req.session.user) return res.status(401).json({ error: 'Требуется вход.' }); next(); }
function owner(req, res, next) { if (req.session.user?.role !== 'owner') return res.status(403).json({ error: 'Действие доступно только владельцу.' }); next(); }
function rowsItems() { return db.prepare('SELECT id,type,category,number,title,body,punishment,updated_at AS updatedAt,sort_order AS sortOrder,image FROM items ORDER BY sort_order,id').all(); }
function getSettings() { return Object.fromEntries(db.prepare('SELECT key,value FROM settings').all().map(x => [x.key, JSON.parse(x.value)])); }
function writeBackupFile() { const file=`raicore-${new Date().toISOString().replace(/[:.]/g,'-')}.json`; fs.writeFileSync(path.join(BACKUP_DIR,file),JSON.stringify({...publicData(),exportedAt:new Date().toISOString(),format:'raicore-backup-v1'},null,2)); return file; }
function publicData() { return { items: rowsItems(), categories: db.prepare('SELECT name FROM categories ORDER BY sort_order,name').all().map(x => x.name), settings: getSettings() }; }
function validItem(x) { return x && ['rule','document'].includes(x.type) && typeof x.category === 'string' && x.category.trim().length <= 80 && typeof x.title === 'string' && x.title.trim().length <= 180 && typeof x.body === 'string' && x.body.trim().length > 0 && x.body.length <= 100000 && (x.number === undefined || typeof x.number === 'string') && (x.punishment === undefined || typeof x.punishment === 'string') && (x.image === undefined || x.image === null || (typeof x.image === 'string' && x.image.startsWith('/uploads/'))); }
function normalizeItem(x, id, order) { return { id, type:x.type, category:x.category.trim(), number:x.number || '', title:x.title.trim(), body:x.body, punishment:x.punishment || '', updatedAt:x.updatedAt || new Date().toISOString().slice(0,10), sortOrder:order, image:x.image || null }; }
app.get('/api/csrf', (req,res) => { if (!req.session.csrfToken) req.session.csrfToken = crypto.randomBytes(32).toString('hex'); res.json({ token:req.session.csrfToken }); });
app.get('/api/public', (_req,res) => res.json(publicData()));
app.get('/api/me', (req,res) => res.json({ user:req.session.user || null, ownerConfigured: db.prepare("SELECT COUNT(*) n FROM users WHERE role='owner'").get().n > 0 }));
app.post('/api/login', loginLimiter, csrf, (req,res) => {
  const email = String(req.body.email || '').trim().toLowerCase(), password = String(req.body.password || '');
  const u = db.prepare('SELECT id,email,password_hash,role FROM users WHERE email=?').get(email);
  if (!u || !bcrypt.compareSync(password, u.password_hash)) return res.status(401).json({ error:'Неверный email или пароль.' });
  req.session.regenerate(err => { if (err) return res.status(500).json({error:'Не удалось создать сессию.'}); req.session.user = { id:u.id, email:u.email, role:u.role }; req.session.csrfToken = crypto.randomBytes(32).toString('hex'); res.json({ user:req.session.user, csrfToken:req.session.csrfToken }); });
});
app.post('/api/logout', auth, csrf, (req,res) => req.session.destroy(() => res.json({ ok:true })));
app.get('/api/admin/users', auth, owner, (_req,res) => res.json(db.prepare("SELECT id,email,role,created_at AS createdAt FROM users WHERE role='admin' ORDER BY email").all()));
app.post('/api/admin/users', auth, owner, csrf, (req,res) => {
  const email=String(req.body.email||'').trim().toLowerCase(), password=String(req.body.password||'');
  if (!email.includes('@') || password.length < 12) return res.status(400).json({error:'Укажите корректный email и пароль минимум из 12 символов.'});
  try { const r=db.prepare("INSERT INTO users(email,password_hash,role) VALUES(?,?,'admin')").run(email,bcrypt.hashSync(password,12)); res.status(201).json({id:r.lastInsertRowid,email,role:'admin'}); } catch { res.status(409).json({error:'Пользователь с таким email уже существует.'}); }
});
app.delete('/api/admin/users/:id', auth, owner, csrf, (req,res) => { const r=db.prepare("DELETE FROM users WHERE id=? AND role='admin'").run(Number(req.params.id)); if (!r.changes) return res.status(404).json({error:'Администратор не найден.'}); res.json({ok:true}); });
app.post('/api/admin/items', auth, csrf, (req,res) => { if (!validItem(req.body)) return res.status(400).json({error:'Проверьте тип, категорию, заголовок и текст.'}); const id=crypto.randomUUID(), order=db.prepare('SELECT COALESCE(MAX(sort_order),-1)+1 n FROM items').get().n, x=normalizeItem(req.body,id,order); db.prepare('INSERT INTO items(id,type,category,number,title,body,punishment,updated_at,sort_order,image) VALUES(@id,@type,@category,@number,@title,@body,@punishment,@updatedAt,@sortOrder,@image)').run(x); db.prepare('INSERT OR IGNORE INTO categories(name,sort_order) VALUES(?,(SELECT COALESCE(MAX(sort_order),-1)+1 FROM categories))').run(x.category); res.status(201).json(x); });
app.put('/api/admin/items/:id', auth, csrf, (req,res) => { if (!validItem(req.body)) return res.status(400).json({error:'Проверьте поля материала.'}); const old=db.prepare('SELECT sort_order FROM items WHERE id=?').get(req.params.id); if (!old) return res.status(404).json({error:'Материал не найден.'}); const x=normalizeItem(req.body,req.params.id,old.sort_order); db.prepare('UPDATE items SET type=@type,category=@category,number=@number,title=@title,body=@body,punishment=@punishment,updated_at=@updatedAt,image=@image WHERE id=@id').run(x); db.prepare('INSERT OR IGNORE INTO categories(name,sort_order) VALUES(?,(SELECT COALESCE(MAX(sort_order),-1)+1 FROM categories))').run(x.category); res.json(x); });
app.delete('/api/admin/items/:id', auth, csrf, (req,res) => { const r=db.prepare('DELETE FROM items WHERE id=?').run(req.params.id); if (!r.changes) return res.status(404).json({error:'Материал не найден.'}); res.json({ok:true}); });
app.put('/api/admin/reorder', auth, csrf, (req,res) => { if (!Array.isArray(req.body.ids) || req.body.ids.length > 2000) return res.status(400).json({error:'Некорректный порядок.'}); const update=db.prepare('UPDATE items SET sort_order=? WHERE id=?'); const tx=db.transaction(ids=>ids.forEach((id,i)=>update.run(i,id))); tx(req.body.ids); res.json({ok:true}); });
app.post('/api/admin/categories', auth, csrf, (req,res) => { const name=String(req.body.name||'').trim(); if (!name || name.length>80) return res.status(400).json({error:'Название категории должно быть от 1 до 80 символов.'}); try { db.prepare('INSERT INTO categories(name,sort_order) VALUES(?,(SELECT COALESCE(MAX(sort_order),-1)+1 FROM categories))').run(name); res.status(201).json({name}); } catch { res.status(409).json({error:'Такая категория уже существует.'}); } });
app.put('/api/admin/categories/:name', auth, csrf, (req,res) => { const old=String(req.params.name), name=String(req.body.name||'').trim(); if (!name || name.length>80) return res.status(400).json({error:'Некорректное название.'}); const tx=db.transaction(()=>{const cat=db.prepare('SELECT id FROM categories WHERE name=?').get(old); if(!cat) throw new Error('Категория не найдена.'); db.prepare('UPDATE categories SET name=? WHERE name=?').run(name,old); db.prepare('UPDATE items SET category=? WHERE category=?').run(name,old);}); try{tx();res.json({name});}catch(e){res.status(409).json({error:e.message.includes('UNIQUE')?'Категория уже существует.':e.message});} });
app.delete('/api/admin/categories/:name', auth, csrf, (req,res) => { const name=String(req.params.name); const count=db.prepare('SELECT COUNT(*) n FROM items WHERE category=?').get(name).n; if(count) return res.status(409).json({error:`В категории ${count} материалов. Сначала перенесите или удалите их.`}); db.prepare('DELETE FROM categories WHERE name=?').run(name); res.json({ok:true}); });
app.put('/api/admin/settings', auth, owner, csrf, (req,res) => { const s=req.body; if (!s || typeof s.title!=='string' || typeof s.subtitle!=='string' || !/^#[0-9a-f]{6}$/i.test(s.accent||'') || !/^#[0-9a-f]{6}$/i.test(s.accent2||'')) return res.status(400).json({error:'Некорректные настройки.'}); if (s.banner !== undefined && s.banner !== null && (typeof s.banner !== 'string' || !s.banner.startsWith('/uploads/'))) return res.status(400).json({error:'Недопустимый путь баннера.'}); for(const [k,v] of Object.entries({title:s.title.slice(0,120),subtitle:s.subtitle.slice(0,600),accent:s.accent,accent2:s.accent2,banner:s.banner||null})) db.prepare('INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').run(k,JSON.stringify(v)); res.json(getSettings()); });
app.post('/api/admin/upload', auth, csrf, (req,res) => upload.single('image')(req,res,err=>{ if(err) return res.status(400).json({error:err.code==='LIMIT_FILE_SIZE'?'Изображение больше 3 МБ.':'Не удалось загрузить изображение.'}); if(!req.file) return res.status(400).json({error:'Выберите PNG, JPG, WEBP или GIF.'}); res.json({url:'/uploads/'+req.file.filename}); }));
app.get('/api/admin/export', auth, owner, (_req,res) => { const data={...publicData(),exportedAt:new Date().toISOString(),format:'raicore-backup-v1'}; res.setHeader('Content-Disposition','attachment; filename="raicore-backup.json"'); res.json(data); });
function validateImport(v) { return v && v.format==='raicore-backup-v1' && Array.isArray(v.items) && v.items.length<=2000 && Array.isArray(v.categories) && v.categories.every(c=>typeof c==='string' && c.trim().length>0 && c.length<=80) && v.settings && typeof v.settings==='object' && typeof v.settings.title==='string' && typeof v.settings.subtitle==='string' && /^#[0-9a-f]{6}$/i.test(v.settings.accent||'') && /^#[0-9a-f]{6}$/i.test(v.settings.accent2||'') && (v.settings.banner===undefined || v.settings.banner===null || (typeof v.settings.banner==='string' && v.settings.banner.startsWith('/uploads/'))) && v.items.every(validItem); }
app.post('/api/admin/import', auth, owner, csrf, (req,res) => { const v=req.body; if(!validateImport(v)) return res.status(400).json({error:'Структура JSON не соответствует формату Raicore. База не изменена.'}); const tx=db.transaction(()=>{db.exec('DELETE FROM items; DELETE FROM categories; DELETE FROM settings;'); const ins=db.prepare('INSERT INTO items(id,type,category,number,title,body,punishment,updated_at,sort_order,image) VALUES(@id,@type,@category,@number,@title,@body,@punishment,@updatedAt,@sortOrder,@image)'); v.items.forEach((it,i)=>ins.run(normalizeItem(it,it.id||crypto.randomUUID(),i))); [...new Set(v.categories.concat(v.items.map(x=>x.category)))].forEach((c,i)=>db.prepare('INSERT INTO categories(name,sort_order) VALUES(?,?)').run(c,i)); for(const [k,val] of Object.entries(v.settings)) db.prepare('INSERT INTO settings(key,value) VALUES(?,?)').run(k,JSON.stringify(val));}); try{writeBackupFile();tx();res.json({ok:true,count:v.items.length});}catch(e){res.status(400).json({error:'Импорт отменён: '+e.message});} });
app.post('/api/admin/backup', auth, owner, csrf, (_req,res) => { const file=writeBackupFile(); res.json({ok:true,file}); });
app.post('/api/admin/reset', auth, owner, csrf, (_req,res) => { const tx=db.transaction(()=>{db.exec('DELETE FROM items; DELETE FROM categories; DELETE FROM settings;'); const ins=db.prepare('INSERT INTO items(id,type,category,number,title,body,punishment,updated_at,sort_order,image) VALUES(@id,@type,@category,@number,@title,@body,@punishment,@updatedAt,@sortOrder,@image)'); seed.items.forEach((x,i)=>ins.run({...x,updatedAt:null,sortOrder:i,image:null})); seed.categories.forEach((c,i)=>db.prepare('INSERT INTO categories(name,sort_order) VALUES(?,?)').run(c,i)); Object.entries(seed.settings).forEach(([k,v])=>db.prepare('INSERT INTO settings(key,value) VALUES(?,?)').run(k,JSON.stringify(v)));}); writeBackupFile(); tx(); res.json({ok:true}); });
app.get('*', (_req,res) => res.sendFile(path.join(ROOT,'public','index.html')));
app.listen(PORT, () => console.log(`Raicore запущен: http://localhost:${PORT}`));
