import type Database from 'better-sqlite3';
import type { ThreatIntelEntry } from '../../db/schema.js';
import { logger } from '../../utils/logger.js';

export interface ThreatCheckResult {
  found: boolean;
  severity: string;
  threatType: string;
  source: string;
  confidence: number;
  details: string;
}

export interface ThreatStats {
  total: number;
  active: number;
  byType: Record<string, number>;
  bySeverity: Record<string, number>;
}

interface ThreatRow {
  id: number;
  indicator: string;
  indicator_type: string;
  threat_type: string;
  severity: string;
  source: string;
  confidence: number;
  first_seen: string;
  last_seen: string;
  active: number;
}

let dbRef: Database.Database | null = null;

export function initThreatDb(db: Database.Database): void {
  dbRef = db;
}

function getDb(): Database.Database {
  if (!dbRef) throw new Error('Threat DB not initialised');
  return dbRef;
}

export function checkThreatIndicator(
  indicator: string,
  type: 'email' | 'domain' | 'url' | 'ip',
): ThreatCheckResult {
  try {
    const row = getDb()
      .prepare(
        'SELECT * FROM threat_intel_entries WHERE indicator = ? AND indicator_type = ? AND active = 1',
      )
      .get(indicator.toLowerCase(), type) as ThreatRow | undefined;

    if (!row) {
      return {
        found: false,
        severity: 'none',
        threatType: '',
        source: '',
        confidence: 0,
        details: 'Not found in threat database',
      };
    }

    return {
      found: true,
      severity: row.severity,
      threatType: row.threat_type,
      source: row.source,
      confidence: row.confidence,
      details: `Known ${row.threat_type} indicator (${row.source})`,
    };
  } catch (err) {
    logger.error('checkThreatIndicator error', err);
    return {
      found: false,
      severity: 'none',
      threatType: '',
      source: '',
      confidence: 0,
      details: 'Error checking threat database',
    };
  }
}

export function addThreatIndicator(entry: ThreatIntelEntry, db: Database.Database): void {
  try {
    db.prepare(
      `INSERT INTO threat_intel_entries
        (indicator, indicator_type, threat_type, severity, source, confidence)
       VALUES (?, ?, ?, ?, ?, ?)
       ON CONFLICT(indicator, indicator_type) DO UPDATE SET
         threat_type = excluded.threat_type,
         severity = excluded.severity,
         source = excluded.source,
         confidence = excluded.confidence,
         last_seen = datetime('now'),
         active = 1`,
    ).run(
      entry.indicator.toLowerCase(),
      entry.indicatorType,
      entry.threatType,
      entry.severity,
      entry.source,
      entry.confidence,
    );
  } catch (err) {
    logger.error('addThreatIndicator error', err);
  }
}

export function getThreatStats(db: Database.Database): ThreatStats {
  try {
    const total = (db.prepare('SELECT COUNT(*) as c FROM threat_intel_entries').get() as { c: number }).c;
    const active = (db.prepare('SELECT COUNT(*) as c FROM threat_intel_entries WHERE active = 1').get() as { c: number }).c;

    const typeRows = db
      .prepare('SELECT threat_type, COUNT(*) as c FROM threat_intel_entries GROUP BY threat_type')
      .all() as Array<{ threat_type: string; c: number }>;
    const byType: Record<string, number> = {};
    for (const r of typeRows) byType[r.threat_type] = r.c;

    const sevRows = db
      .prepare('SELECT severity, COUNT(*) as c FROM threat_intel_entries GROUP BY severity')
      .all() as Array<{ severity: string; c: number }>;
    const bySeverity: Record<string, number> = {};
    for (const r of sevRows) bySeverity[r.severity] = r.c;

    return { total, active, byType, bySeverity };
  } catch (err) {
    logger.error('getThreatStats error', err);
    return { total: 0, active: 0, byType: {}, bySeverity: {} };
  }
}
