import 'dotenv/config';
import { createDb, runMigrations } from './index.js';

const db = await createDb();
try {
  await runMigrations(db);
  console.log(`Migrations applied cleanly (dialect=${db.dialect}).`);
} finally {
  await db.close();
}
