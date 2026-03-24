export interface EmailAnalysis {
  id: number;
  emailHash: string;
  fromEmail: string;
  fromDomain: string;
  subject: string;
  rawHeaders: string;
  rawBody: string;
  spfResult: string;
  dkimResult: string;
  dmarcResult: string;
  overallRiskScore: number;
  riskLevel: string;
  analysisDetails: string;
  createdAt: string;
}

export interface SenderReputation {
  id: number;
  emailAddress: string;
  domain: string;
  totalAnalyzed: number;
  phishingCount: number;
  legitimateCount: number;
  lastSeen: string;
  reputationScore: number;
  flaggedIndicators: string;
}

export interface DomainReputation {
  id: number;
  domain: string;
  registrationDate: string;
  reputationScore: number;
  isThreatListed: number;
  threatTypes: string;
  lastChecked: string;
}

export interface ThreatIntelEntry {
  id: number;
  indicator: string;
  indicatorType: string;
  threatType: string;
  severity: string;
  source: string;
  confidence: number;
  firstSeen: string;
  lastSeen: string;
  active: number;
}

export interface UserFeedback {
  id: number;
  analysisId: number;
  isPhishing: number;
  userNote: string;
  submittedAt: string;
}

export interface AnomalyBaseline {
  id: number;
  userId: string;
  metricName: string;
  baselineValue: number;
  stdDev: number;
  updatedAt: string;
}

export const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS email_analyses (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email_hash TEXT NOT NULL,
  from_email TEXT NOT NULL,
  from_domain TEXT NOT NULL,
  subject TEXT NOT NULL DEFAULT '',
  raw_headers TEXT NOT NULL DEFAULT '',
  raw_body TEXT NOT NULL DEFAULT '',
  spf_result TEXT NOT NULL DEFAULT 'none',
  dkim_result TEXT NOT NULL DEFAULT 'none',
  dmarc_result TEXT NOT NULL DEFAULT 'none',
  overall_risk_score REAL NOT NULL DEFAULT 0,
  risk_level TEXT NOT NULL DEFAULT 'safe',
  analysis_details TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS sender_reputations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email_address TEXT NOT NULL UNIQUE,
  domain TEXT NOT NULL,
  total_analyzed INTEGER NOT NULL DEFAULT 0,
  phishing_count INTEGER NOT NULL DEFAULT 0,
  legitimate_count INTEGER NOT NULL DEFAULT 0,
  last_seen TEXT NOT NULL DEFAULT (datetime('now')),
  reputation_score REAL NOT NULL DEFAULT 50,
  flagged_indicators TEXT NOT NULL DEFAULT '[]'
);

CREATE TABLE IF NOT EXISTS domain_reputations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain TEXT NOT NULL UNIQUE,
  registration_date TEXT NOT NULL DEFAULT '',
  reputation_score REAL NOT NULL DEFAULT 50,
  is_threat_listed INTEGER NOT NULL DEFAULT 0,
  threat_types TEXT NOT NULL DEFAULT '[]',
  last_checked TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS threat_intel_entries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  indicator TEXT NOT NULL,
  indicator_type TEXT NOT NULL,
  threat_type TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'medium',
  source TEXT NOT NULL DEFAULT 'manual',
  confidence REAL NOT NULL DEFAULT 0.8,
  first_seen TEXT NOT NULL DEFAULT (datetime('now')),
  last_seen TEXT NOT NULL DEFAULT (datetime('now')),
  active INTEGER NOT NULL DEFAULT 1,
  UNIQUE(indicator, indicator_type)
);

CREATE TABLE IF NOT EXISTS user_feedbacks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  analysis_id INTEGER NOT NULL,
  is_phishing INTEGER NOT NULL,
  user_note TEXT NOT NULL DEFAULT '',
  submitted_at TEXT NOT NULL DEFAULT (datetime('now')),
  FOREIGN KEY (analysis_id) REFERENCES email_analyses(id)
);

CREATE TABLE IF NOT EXISTS anomaly_baselines (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT NOT NULL,
  metric_name TEXT NOT NULL,
  baseline_value REAL NOT NULL DEFAULT 0,
  std_dev REAL NOT NULL DEFAULT 1,
  updated_at TEXT NOT NULL DEFAULT (datetime('now')),
  UNIQUE(user_id, metric_name)
);

CREATE INDEX IF NOT EXISTS idx_email_analyses_hash ON email_analyses(email_hash);
CREATE INDEX IF NOT EXISTS idx_email_analyses_from ON email_analyses(from_email);
CREATE INDEX IF NOT EXISTS idx_threat_intel_indicator ON threat_intel_entries(indicator, indicator_type);
CREATE INDEX IF NOT EXISTS idx_sender_rep_email ON sender_reputations(email_address);
CREATE INDEX IF NOT EXISTS idx_domain_rep_domain ON domain_reputations(domain);
`;
