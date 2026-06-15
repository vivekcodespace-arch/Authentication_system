import Database from 'better-sqlite3';
import { readFileSync } from 'node:fs';

const db = new Database('auth.db');
console.log("Current Working Dir:")
console.log(process.cwd())
const schema = readFileSync('./db/schema.sql', 'utf-8');
db.exec(schema);
console.log('✅ Database initialized: users table created.');