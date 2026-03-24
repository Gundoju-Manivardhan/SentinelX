import type Database from 'better-sqlite3';
import { logger } from '../../utils/logger.js';

export interface DomainReputationResult {
  score: number;
  riskLevel: string;
  age: number;
  isThreatListed: boolean;
  threatTypes: string[];
  details: string[];
}

interface DomainRow {
  id: number;
  domain: string;
  registration_date: string;
  reputation_score: number;
  is_threat_listed: number;
  threat_types: string;
  last_checked: string;
}

const SUSPICIOUS_TLDS = new Set([
  'xyz', 'top', 'click', 'link', 'work', 'gq', 'ml', 'cf', 'ga', 'tk',
  'pw', 'cc', 'icu', 'vip', 'online', 'site', 'website',
]);

const KNOWN_BRANDS = [
  'paypal', 'amazon', 'google', 'microsoft', 'apple', 'facebook',
  'netflix', 'chase', 'wellsfargo', 'bankofamerica', 'dropbox', 'linkedin',
];

function domainEntropy(domain: string): number {
  const freq: Record<string, number> = {};
  for (const c of domain) freq[c] = (freq[c] ?? 0) + 1;
  const len = domain.length;
  return -Object.values(freq).reduce((sum, f) => {
    const p = f / len;
    return sum + p * Math.log2(p);
  }, 0);
}

function hasPunycodeIdna(domain: string): boolean {
  return domain.startsWith('xn--') || domain.includes('.xn--');
}

function isTyposquatting(domain: string): string | null {
  const base = domain.split('.')[0].toLowerCase();
  for (const brand of KNOWN_BRANDS) {
    if (base !== brand && levenshtein(base, brand) <= 2) return brand;
  }
  return null;
}

function levenshtein(a: string, b: string): number {
  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, (_, i) =>
    Array.from({ length: n + 1 }, (_, j) => (i === 0 ? j : j === 0 ? i : 0)),
  );
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      dp[i][j] =
        a[i - 1] === b[j - 1]
          ? dp[i - 1][j - 1]
          : 1 + Math.min(dp[i - 1][j], dp[i][j - 1], dp[i - 1][j - 1]);
    }
  }
  return dp[m][n];
}

function riskLevelFor(score: number): string {
  if (score >= 80) return 'safe';
  if (score >= 60) return 'low';
  if (score >= 40) return 'medium';
  if (score >= 20) return 'high';
  return 'critical';
}

export async function getDomainReputation(
  domain: string,
  db: Database.Database,
): Promise<DomainReputationResult> {
  try {
    const row = db
      .prepare('SELECT * FROM domain_reputations WHERE domain = ?')
      .get(domain) as DomainRow | undefined;

    let score = 50;
    let isThreatListed = false;
    let threatTypes: string[] = [];
    const details: string[] = [];

    if (row) {
      score = row.reputation_score;
      isThreatListed = row.is_threat_listed === 1;
      threatTypes = JSON.parse(row.threat_types || '[]');
      if (isThreatListed) details.push('Domain is in threat list');
    }

    // Heuristic analysis
    const tld = domain.split('.').pop()?.toLowerCase() ?? '';
    if (SUSPICIOUS_TLDS.has(tld)) {
      score = Math.max(0, score - 20);
      details.push(`Suspicious TLD: .${tld}`);
    }

    const entropy = domainEntropy(domain.split('.')[0]);
    if (entropy > 3.8) {
      score = Math.max(0, score - 15);
      details.push(`High entropy domain name (entropy: ${entropy.toFixed(2)})`);
    }

    if (domain.length > 30) {
      score = Math.max(0, score - 10);
      details.push('Unusually long domain name');
    }

    if (hasPunycodeIdna(domain)) {
      score = Math.max(0, score - 25);
      details.push('IDN/Punycode domain – possible homograph attack');
    }

    const squatTarget = isTyposquatting(domain);
    if (squatTarget) {
      score = Math.max(0, score - 30);
      details.push(`Possible typosquatting of ${squatTarget}`);
    }

    return {
      score,
      riskLevel: riskLevelFor(score),
      age: 0,
      isThreatListed,
      threatTypes,
      details,
    };
  } catch (err) {
    logger.error('getDomainReputation error', err);
    return {
      score: 50,
      riskLevel: 'medium',
      age: 0,
      isThreatListed: false,
      threatTypes: [],
      details: ['Error retrieving domain reputation'],
    };
  }
}
