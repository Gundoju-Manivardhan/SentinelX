import type Database from 'better-sqlite3';
import { logger } from '../../utils/logger.js';

export interface SenderReputationResult {
  score: number;
  riskLevel: string;
  totalAnalyzed: number;
  phishingRate: number;
  firstSeen: string;
  details: string[];
}

interface SenderRow {
  id: number;
  email_address: string;
  domain: string;
  total_analyzed: number;
  phishing_count: number;
  legitimate_count: number;
  last_seen: string;
  reputation_score: number;
  flagged_indicators: string;
}

function riskLevelFor(score: number): string {
  if (score >= 80) return 'safe';
  if (score >= 60) return 'low';
  if (score >= 40) return 'medium';
  if (score >= 20) return 'high';
  return 'critical';
}

export function getSenderReputation(
  emailAddress: string,
  db: Database.Database,
): SenderReputationResult {
  try {
    const row = db
      .prepare('SELECT * FROM sender_reputations WHERE email_address = ?')
      .get(emailAddress) as SenderRow | undefined;

    if (!row) {
      return {
        score: 50,
        riskLevel: 'medium',
        totalAnalyzed: 0,
        phishingRate: 0,
        firstSeen: '',
        details: ['No historical data for this sender'],
      };
    }

    const phishingRate =
      row.total_analyzed > 0 ? row.phishing_count / row.total_analyzed : 0;
    const details: string[] = [];

    if (row.total_analyzed > 0)
      details.push(`${row.total_analyzed} previous analyses`);
    if (phishingRate > 0)
      details.push(`${(phishingRate * 100).toFixed(1)}% phishing rate`);

    const flagged: string[] = JSON.parse(row.flagged_indicators || '[]');
    details.push(...flagged);

    return {
      score: row.reputation_score,
      riskLevel: riskLevelFor(row.reputation_score),
      totalAnalyzed: row.total_analyzed,
      phishingRate,
      firstSeen: row.last_seen,
      details,
    };
  } catch (err) {
    logger.error('getSenderReputation error', err);
    return {
      score: 50,
      riskLevel: 'medium',
      totalAnalyzed: 0,
      phishingRate: 0,
      firstSeen: '',
      details: ['Error retrieving sender reputation'],
    };
  }
}

export function updateSenderReputation(
  emailAddress: string,
  isPhishing: boolean,
  db: Database.Database,
): void {
  try {
    const domain = emailAddress.split('@')[1] ?? '';
    const existing = db
      .prepare('SELECT * FROM sender_reputations WHERE email_address = ?')
      .get(emailAddress) as SenderRow | undefined;

    if (!existing) {
      const initialScore = isPhishing ? 20 : 80;
      db.prepare(
        `INSERT INTO sender_reputations
          (email_address, domain, total_analyzed, phishing_count, legitimate_count, reputation_score)
         VALUES (?, ?, 1, ?, ?, ?)`,
      ).run(emailAddress, domain, isPhishing ? 1 : 0, isPhishing ? 0 : 1, initialScore);
      return;
    }

    const total = existing.total_analyzed + 1;
    const phishing = existing.phishing_count + (isPhishing ? 1 : 0);
    const phishingRate = phishing / total;
    const newScore = Math.max(0, Math.min(100, 100 - phishingRate * 100));

    db.prepare(
      `UPDATE sender_reputations
       SET total_analyzed = ?, phishing_count = ?, legitimate_count = ?,
           reputation_score = ?, last_seen = datetime('now')
       WHERE email_address = ?`,
    ).run(total, phishing, total - phishing, newScore, emailAddress);
  } catch (err) {
    logger.error('updateSenderReputation error', err);
  }
}
