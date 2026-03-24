import type Database from 'better-sqlite3';
import { updateSenderReputation } from '../reputation/senderReputation.js';
import { logger } from '../../utils/logger.js';

export interface FeedbackResult {
  success: boolean;
  id: number;
  message: string;
}

export interface FeedbackStats {
  total: number;
  phishingReported: number;
  legitimateReported: number;
  phishingRate: number;
}

export interface LearningResult {
  processed: number;
  errors: number;
}

interface FeedbackRow {
  id: number;
  analysis_id: number;
  is_phishing: number;
  user_note: string;
  submitted_at: string;
}

interface AnalysisRow {
  id: number;
  from_email: string;
}

export function submitFeedback(
  analysisId: number,
  isPhishing: boolean,
  userNote: string,
  db: Database.Database,
): FeedbackResult {
  try {
    const analysis = db
      .prepare('SELECT id, from_email FROM email_analyses WHERE id = ?')
      .get(analysisId) as AnalysisRow | undefined;

    if (!analysis) {
      return { success: false, id: -1, message: 'Analysis not found' };
    }

    const result = db
      .prepare(
        'INSERT INTO user_feedbacks (analysis_id, is_phishing, user_note) VALUES (?, ?, ?)',
      )
      .run(analysisId, isPhishing ? 1 : 0, userNote);

    // Update sender reputation based on feedback
    updateSenderReputation(analysis.from_email, isPhishing, db);

    return {
      success: true,
      id: result.lastInsertRowid as number,
      message: 'Feedback submitted successfully',
    };
  } catch (err) {
    logger.error('submitFeedback error', err);
    return { success: false, id: -1, message: 'Error submitting feedback' };
  }
}

export function getFeedbackStats(db: Database.Database): FeedbackStats {
  try {
    const total = (
      db.prepare('SELECT COUNT(*) as c FROM user_feedbacks').get() as { c: number }
    ).c;
    const phishingReported = (
      db
        .prepare('SELECT COUNT(*) as c FROM user_feedbacks WHERE is_phishing = 1')
        .get() as { c: number }
    ).c;
    const legitimateReported = total - phishingReported;
    return {
      total,
      phishingReported,
      legitimateReported,
      phishingRate: total > 0 ? phishingReported / total : 0,
    };
  } catch (err) {
    logger.error('getFeedbackStats error', err);
    return { total: 0, phishingReported: 0, legitimateReported: 0, phishingRate: 0 };
  }
}

export function processFeedbackForLearning(db: Database.Database): LearningResult {
  let processed = 0;
  let errors = 0;

  try {
    const unprocessed = db
      .prepare(
        `SELECT f.*, a.from_email FROM user_feedbacks f
         JOIN email_analyses a ON f.analysis_id = a.id
         ORDER BY f.submitted_at DESC LIMIT 100`,
      )
      .all() as Array<FeedbackRow & { from_email: string }>;

    for (const row of unprocessed) {
      try {
        updateSenderReputation(row.from_email, row.is_phishing === 1, db);
        processed++;
      } catch {
        errors++;
      }
    }
  } catch (err) {
    logger.error('processFeedbackForLearning error', err);
  }

  return { processed, errors };
}
