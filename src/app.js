import path from 'node:path';
import { fileURLToPath } from 'node:url';
import express from 'express';
import cookieParser from 'cookie-parser';
import helmet from 'helmet';
import multer from 'multer';
import { enforceSameOrigin } from './middleware/csrf.js';
import { createAuthRouter } from './routes/auth.js';
import { createDocumentsRouter } from './routes/documents.js';
import { createSharesRouter } from './routes/shares.js';
import { createAuditRouter } from './routes/audit.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, '..', 'public');

export function createApp(db, options = {}) {
  const app = express();

  // Trust reverse proxy headers (Render / Railway / Fly / Vercel) for req.ip & secure cookies
  app.set('trust proxy', 1);

  app.use(
    helmet({
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'", "'unsafe-inline'"],
          imgSrc: ["'self'", 'blob:', 'data:'],
          frameSrc: ["'self'", 'blob:'],
          objectSrc: ["'none'"],
        },
      },
    })
  );

  app.use(express.json({ limit: '1mb' }));
  app.use(cookieParser());
  app.use(enforceSameOrigin);

  app.get('/api/health', async (req, res) => {
    try {
      await db.queryOne('SELECT 1 AS ok');
      return res.json({ status: 'ok', dialect: db.dialect });
    } catch {
      return res.status(503).json({ status: 'error' });
    }
  });

  app.use('/api/auth', createAuthRouter(db, options));
  app.use('/api/documents', createDocumentsRouter(db));
  app.use('/api/shares', createSharesRouter(db));
  app.use('/api/audit', createAuditRouter(db));

  // Return JSON 404 for unknown API paths
  app.use('/api', (req, res) => {
    return res.status(404).json({ error: 'API endpoint not found' });
  });

  // Serve static frontend assets (no user uploads are ever placed here)
  app.use(express.static(PUBLIC_DIR));

  app.get('*', (req, res) => {
    return res.sendFile(path.join(PUBLIC_DIR, 'index.html'));
  });

  // Central error handler
  app.use((err, req, res, _next) => {
    if (err instanceof multer.MulterError) {
      if (err.code === 'LIMIT_FILE_SIZE') {
        return res.status(413).json({ error: 'File exceeds the 10 MB upload limit' });
      }
      return res.status(400).json({ error: err.message });
    }
    if (process.env.NODE_ENV !== 'test') {
      console.error('Unhandled error:', err);
    }
    return res.status(500).json({ error: 'Internal server error' });
  });

  return app;
}
