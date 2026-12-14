import 'dotenv/config';
import crypto from 'node:crypto';
import { createDb, runMigrations } from './db/index.js';
import { hashPassword } from './lib/crypto.js';
import { createApp } from './app.js';

async function bootstrapAdminIfConfigured(db) {
  const email = process.env.ADMIN_EMAIL?.trim().toLowerCase();
  const password = process.env.ADMIN_PASSWORD;
  const name = process.env.ADMIN_NAME?.trim() || 'Vault Admin';
  if (!email || !password) return;

  const existing = await db.queryOne('SELECT id FROM users WHERE email = $1', [email]);
  if (existing) return;

  const id = crypto.randomUUID();
  const passwordHash = await hashPassword(password);
  await db.query(
    `INSERT INTO users (id, email, name, password_hash, role, created_at)
     VALUES ($1, $2, $3, $4, 'admin', $5)`,
    [id, email, name, passwordHash, new Date().toISOString()]
  );
  console.log(`Bootstrapped admin account: ${email}`);
}

const PORT = Number(process.env.PORT || 3000);
const db = await createDb();
await runMigrations(db);
await bootstrapAdminIfConfigured(db);

const app = createApp(db);
const server = app.listen(PORT, () => {
  console.log(`TrustVault listening on http://localhost:${PORT} (db=${db.dialect})`);
});

async function shutdown() {
  server.close(async () => {
    await db.close();
    process.exit(0);
  });
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
