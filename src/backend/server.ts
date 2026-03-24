import express, { type Request, type Response, type NextFunction } from 'express';
import { initDatabase } from './db/init.js';
import { initThreatDb } from './services/threatIntelligence/threatDb.js';
import emailAnalysisRouter from './api/emailAnalysis.js';
import feedbackRouter from './api/feedback.js';
import threatIntelRouter from './api/threatIntel.js';
import { logger } from './utils/logger.js';

export const app = express();
const PORT = parseInt(process.env.PORT ?? '3001', 10);

// Middleware
app.use(
  express.json({ limit: '10mb' }),
);
app.use(express.urlencoded({ extended: true }));

// CORS for local Vite dev server
app.use((_req: Request, res: Response, next: NextFunction): void => {
  const origin = _req.headers['origin'];
  const allowed = ['http://localhost:3000', 'http://127.0.0.1:3000'];
  if (origin && allowed.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
  }
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  res.setHeader('Access-Control-Max-Age', '86400');
  if (_req.method === 'OPTIONS') {
    res.sendStatus(204);
    return;
  }
  next();
});

// Health check
app.get('/health', (_req: Request, res: Response): void => {
  res.json({ status: 'ok', timestamp: new Date().toISOString(), service: 'SentinelX Backend' });
});

// Routers
app.use('/api/email', emailAnalysisRouter);
app.use('/api/feedback', feedbackRouter);
app.use('/api/threats', threatIntelRouter);

// 404
app.use((_req: Request, res: Response): void => {
  res.status(404).json({ error: 'Not found' });
});

// Error handler
app.use((err: Error, _req: Request, res: Response, _next: NextFunction): void => {
  logger.error('Unhandled error', err);
  res.status(500).json({ error: 'Internal server error' });
});

// Bootstrap
const db = initDatabase();
initThreatDb(db);

app.listen(PORT, () => {
  logger.info(`SentinelX backend listening on port ${PORT}`);
});
