import { Router, type Request, type Response } from 'express';
import { getDb } from '../db/init.js';
import {
  checkThreatIndicator,
  addThreatIndicator,
  getThreatStats,
} from '../services/threatIntelligence/threatDb.js';
import type { ThreatIntelEntry } from '../db/schema.js';
import { logger } from '../utils/logger.js';
import { createRateLimiter } from '../middleware/rateLimiter.js';

const router = Router();
const limiter = createRateLimiter(60);

router.get('/', limiter, (_req: Request, res: Response): void => {
  try {
    const db = getDb();
    const rows = db
      .prepare(
        `SELECT id, indicator, indicator_type, threat_type, severity, source, confidence, first_seen, last_seen, active
         FROM threat_intel_entries WHERE active = 1 ORDER BY last_seen DESC LIMIT 100`,
      )
      .all();
    res.json(rows);
  } catch (err) {
    logger.error('List threats error', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

router.post('/', limiter, (req: Request, res: Response): void => {
  try {
    const body = req.body as Partial<ThreatIntelEntry>;
    if (!body.indicator || !body.indicatorType || !body.threatType) {
      res.status(400).json({ error: 'indicator, indicatorType, and threatType are required' });
      return;
    }

    const entry: ThreatIntelEntry = {
      id: 0,
      indicator: body.indicator,
      indicatorType: body.indicatorType,
      threatType: body.threatType,
      severity: body.severity ?? 'medium',
      source: body.source ?? 'manual',
      confidence: body.confidence ?? 0.8,
      firstSeen: new Date().toISOString(),
      lastSeen: new Date().toISOString(),
      active: 1,
    };

    const db = getDb();
    addThreatIndicator(entry, db);
    res.status(201).json({ message: 'Threat indicator added' });
  } catch (err) {
    logger.error('Add threat error', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

router.get('/stats', limiter, (_req: Request, res: Response): void => {
  try {
    const db = getDb();
    res.json(getThreatStats(db));
  } catch (err) {
    logger.error('Threat stats error', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

router.get('/check/:indicator', limiter, (req: Request, res: Response): void => {
  try {
    const indicator = decodeURIComponent(req.params['indicator'] ?? '');
    const type = (req.query['type'] as 'email' | 'domain' | 'url' | 'ip') ?? 'domain';

    if (!['email', 'domain', 'url', 'ip'].includes(type)) {
      res.status(400).json({ error: 'type must be email, domain, url, or ip' });
      return;
    }

    res.json(checkThreatIndicator(indicator, type));
  } catch (err) {
    logger.error('Check threat error', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

export default router;
