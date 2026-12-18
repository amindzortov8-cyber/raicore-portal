require('dotenv').config();
const Database=require('better-sqlite3');
const bcrypt=require('bcryptjs');
const path=require('path');
const email=String(process.env.OWNER_EMAIL||'').trim().toLowerCase();
const password=String(process.env.OWNER_PASSWORD||'');
if(!email.includes('@')||password.length<12){console.error('Задайте OWNER_EMAIL и OWNER_PASSWORD (минимум 12 символов) в .env.');process.exit(1)}
const db=new Database(path.join(__dirname,'..','data','raicore.sqlite'));
const hash=bcrypt.hashSync(password,12);
const tx=db.transaction(()=>{
  const owner=db.prepare("SELECT id FROM users WHERE role='owner' ORDER BY id LIMIT 1").get();
  db.prepare("UPDATE users SET role='admin' WHERE role='owner'").run();
  if(owner) db.prepare("UPDATE users SET email=?,password_hash=?,role='owner' WHERE id=?").run(email,hash,owner.id);
  else db.prepare("INSERT INTO users(email,password_hash,role) VALUES(?,?,'owner')").run(email,hash);
});
tx();db.close();console.log(`Учётная запись владельца обновлена: ${email}`);
