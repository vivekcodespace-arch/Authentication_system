import Database from 'better-sqlite3';
const db = new Database('auth.db');
const info = db.prepare("SELECT sql FROM sqlite_master WHERE name = 'users'").get();
console.log(info);