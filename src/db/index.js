import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import pg from 'pg';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, '..', '..');

/**
 * Convert PostgreSQL-style $1, $2 placeholders to SQLite ?1, ?2 placeholders
 * outside of single-quoted SQL string literals.
 */
function toSqliteSql(sql) {
  let out = '';
  let inSingleQuote = false;
  for (let i = 0; i < sql.length; i += 1) {
    const ch = sql[i];
    if (ch === "'") {
      out += ch;
      if (inSingleQuote && sql[i + 1] === "'") {
        out += "'";
        i += 1;
      } else {
        inSingleQuote = !inSingleQuote;
      }
      continue;
    }
    if (!inSingleQuote && ch === '$' && i + 1 < sql.length && /\d/.test(sql[i + 1])) {
      let j = i + 1;
      while (j < sql.length && /\d/.test(sql[j])) j += 1;
      out += `?${sql.slice(i + 1, j)}`;
      i = j - 1;
      continue;
    }
    out += ch;
  }
  return out;
}

function normalizeRow(row) {
  if (!row) return null;
  const plain = { ...row };
  for (const [k, v] of Object.entries(plain)) {
    if (v instanceof Uint8Array && !Buffer.isBuffer(v)) {
      plain[k] = Buffer.from(v);
    }
  }
  return plain;
}

function createSqliteAdapter(sqlitePath) {
  const raw = new DatabaseSync(sqlitePath);
  raw.exec('PRAGMA foreign_keys = ON;');
  if (sqlitePath !== ':memory:') {
    raw.exec('PRAGMA journal_mode = WAL;');
    raw.exec('PRAGMA busy_timeout = 5000;');
  }

  function makeExecutor() {
    return {
      dialect: 'sqlite',
      async query(sql, params = []) {
        const converted = toSqliteSql(sql);
        const stmt = raw.prepare(converted);
        const trimmed = converted.trim().toUpperCase();
        const returnsRows =
          trimmed.startsWith('SELECT') ||
          trimmed.startsWith('WITH') ||
          /\bRETURNING\b/i.test(converted);
        if (returnsRows) {
          const rows = stmt.all(...params).map(normalizeRow);
          return { rows, rowCount: rows.length };
        }
        const info = stmt.run(...params);
        return { rows: [], rowCount: Number(info.changes ?? 0) };
      },
      async queryOne(sql, params = []) {
        const res = await this.query(sql, params);
        return res.rows[0] ?? null;
      },
      async exec(sql) {
        raw.exec(sql);
      },
    };
  }

  const base = makeExecutor();
  return {
    ...base,
    rawSqlite: raw,
    async transaction(fn) {
      raw.exec('BEGIN IMMEDIATE;');
      try {
        const result = await fn(base);
        raw.exec('COMMIT;');
        return result;
      } catch (err) {
        try {
          raw.exec('ROLLBACK;');
        } catch {
          // Ignore rollback error if transaction already rolled back
        }
        throw err;
      }
    },
    async close() {
      raw.close();
    },
  };
}

function createPostgresAdapter(connectionString) {
  const isLocal =
    connectionString.includes('localhost') || connectionString.includes('127.0.0.1');
  const pool = new pg.Pool({
    connectionString,
    ssl: isLocal ? false : { rejectUnauthorized: false },
  });

  function wrapClient(client) {
    return {
      dialect: 'postgres',
      async query(sql, params = []) {
        const res = await client.query(sql, params);
        return { rows: res.rows, rowCount: res.rowCount ?? res.rows.length };
      },
      async queryOne(sql, params = []) {
        const res = await this.query(sql, params);
        return res.rows[0] ?? null;
      },
      async exec(sql) {
        await client.query(sql);
      },
    };
  }

  const base = wrapClient(pool);
  return {
    ...base,
    async transaction(fn, { lockAudit = false } = {}) {
      const client = await pool.connect();
      const tx = wrapClient(client);
      try {
        await client.query('BEGIN');
        if (lockAudit) {
          // Serialize hash-chained audit writes across concurrent requests
          await client.query('SELECT pg_advisory_xact_lock(98421001)');
        }
        const result = await fn(tx);
        await client.query('COMMIT');
        return result;
      } catch (err) {
        try {
          await client.query('ROLLBACK');
        } catch {
          // Ignore rollback errors
        }
        throw err;
      } finally {
        client.release();
      }
    },
    async close() {
      await pool.end();
    },
  };
}

export async function createDb(options = {}) {
  const databaseUrl = options.databaseUrl ?? process.env.DATABASE_URL ?? '';
  if (databaseUrl && databaseUrl.trim().length > 0) {
    return createPostgresAdapter(databaseUrl.trim());
  }
  const sqlitePath =
    options.sqlitePath ??
    process.env.SQLITE_PATH ??
    path.join(ROOT_DIR, 'trustvault.sqlite');
  return createSqliteAdapter(sqlitePath);
}

export async function runMigrations(db) {
  const dialectDir = db.dialect === 'postgres' ? 'postgres' : 'sqlite';
  const migrationsDir = path.join(ROOT_DIR, 'migrations', dialectDir);

  await db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version TEXT PRIMARY KEY,
      applied_at TEXT NOT NULL
    );
  `);

  const files = fs
    .readdirSync(migrationsDir)
    .filter((f) => f.endsWith('.sql'))
    .sort();

  for (const file of files) {
    const existing = await db.queryOne(
      'SELECT version FROM schema_migrations WHERE version = $1',
      [file]
    );
    if (existing) continue;

    const sql = fs.readFileSync(path.join(migrationsDir, file), 'utf8');
    await db.transaction(async (tx) => {
      await tx.exec(sql);
      await tx.query(
        'INSERT INTO schema_migrations (version, applied_at) VALUES ($1, $2)',
        [file, new Date().toISOString()]
      );
    });
  }
}
