export type RiskLevel = 'safe' | 'low' | 'medium' | 'high' | 'critical';

export interface SpoofingIndicator {
  type: string;
  description: string;
  severity: string;
}

export interface SuspiciousAttachment {
  filename: string;
  reasons: string[];
  riskScore: number;
}

export interface AuthResult {
  result: string;
  explanation: string;
}

export interface HeaderAnalysisResult {
  spoofingIndicators: SpoofingIndicator[];
  suspiciousHeaders: string[];
  headerChainValid: boolean;
  timeAnomaly: boolean;
  score: number;
  details: string[];
  originCountry?: string;
}

export interface BodyAnalysisResult {
  phishingKeywords: string[];
  urgencyScore: number;
  threatScore: number;
  impersonationScore: number;
  linkCount: number;
  suspiciousLinks: string[];
  externalImages: number;
  formCount: number;
  score: number;
  details: string[];
}

export interface AttachmentAnalysisResult {
  suspiciousAttachments: SuspiciousAttachment[];
  malwareIndicators: string[];
  score: number;
}

export interface ReputationResult {
  score: number;
  riskLevel: string;
  totalAnalyzed?: number;
  phishingRate?: number;
  age?: number;
  isThreatListed?: boolean;
  details: string[];
}

export interface AnalysisResult {
  id: number;
  riskLevel: RiskLevel;
  overallScore: number;
  confidence: number;
  recommendation: string;
  breakdown: {
    authentication: number;
    content: number;
    reputation: number;
    ml: number;
    anomaly: number;
  };
  authentication: {
    spf: AuthResult;
    dkim: AuthResult;
    dmarc: AuthResult;
  };
  header: HeaderAnalysisResult;
  body: BodyAnalysisResult;
  attachments: AttachmentAnalysisResult;
  senderReputation: ReputationResult;
  domainReputation: ReputationResult;
}

export interface EmailData {
  rawEmail?: string;
  from?: string;
  subject?: string;
  headers?: string;
  body?: string;
}

export interface RecentAnalysis {
  id: number;
  fromEmail: string;
  subject: string;
  riskLevel: RiskLevel;
  overallScore: number;
  createdAt: string;
}

export interface ThreatStats {
  totalAnalyses: number;
  phishingDetected: number;
  safeEmails: number;
  riskDistribution: Record<string, number>;
}

export interface FeedbackStats {
  total: number;
  correct: number;
  accuracy: number;
}
