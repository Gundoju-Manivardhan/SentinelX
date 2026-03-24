import { Router, type Request, type Response } from 'express';
import { getDb } from '../db/init.js';
import {
  submitFeedback,
  getFeedbackStats,
} from '../services/threatIntelligence/feedbackLoop.js';
import { logger } from '../utils/logger.js';
import { apiLimiter } from '../middleware/rateLimiter.js';

const router = Router();
const limiter = apiLimiter;

router.post('/', limiter, (req: Request, res: Response): void => {
  try {
    const { analysisId, isPhishing, note } = req.body as {
      analysisId?: unknown;
      isPhishing?: unknown;
      note?: unknown;
    };

    if (typeof analysisId !== 'number' || typeof isPhishing !== 'boolean') {
      res.status(400).json({ error: 'analysisId (number) and isPhishing (boolean) are required' });
      return;
    }

    const userNote = typeof note === 'string' ? note : '';
    const db = getDb();
    const result = submitFeedback(analysisId, isPhishing, userNote, db);

    if (!result.success) {
      res.status(404).json({ error: result.message });
      return;
    }

    res.json(result);
  } catch (err) {
    logger.error('Submit feedback error', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

router.get('/stats', limiter, (_req: Request, res: Response): void => {
  try {
    const db = getDb();
    res.json(getFeedbackStats(db));
  } catch (err) {
    logger.error('Feedback stats error', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

export default router;
