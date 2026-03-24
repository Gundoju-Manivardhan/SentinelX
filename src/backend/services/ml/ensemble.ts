import type { SPFResult } from '../authentication/spf.js';
import type { DKIMResult } from '../authentication/dkim.js';
import type { DMARCResult } from '../authentication/dmarc.js';

export interface EnsembleInputs {
  spfResult: SPFResult;
  dkimResult: DKIMResult;
  dmarcResult: DMARCResult;
  headerScore: number;
  bodyScore: number;
  attachmentScore: number;
  senderRepScore: number;
  domainRepScore: number;
  mlScore: number;
  anomalyScore: number;
}

export interface ScoreBreakdown {
  authentication: number;
  contentAnalysis: number;
  reputation: number;
  mlClassifier: number;
  anomalyDetection: number;
}

export interface EnsembleResult {
  overallScore: number;
  riskLevel: 'safe' | 'low' | 'medium' | 'high' | 'critical';
  confidence: number;
  breakdown: ScoreBreakdown;
  recommendation: string;
}

function authScore(spf: SPFResult, dkim: DKIMResult, dmarc: DMARCResult): number {
  let score = 0;
  if (spf.result !== 'pass') score += spf.result === 'fail' ? 40 : 20;
  if (dkim.result !== 'pass') score += dkim.result === 'fail' ? 30 : 15;
  if (dmarc.result === 'fail') score += 30;
  return Math.min(score, 100);
}

function repScoreToRisk(score: number): number {
  // reputation score 0-100 where 100 = trusted; convert to risk 0-100
  return Math.max(0, 100 - score);
}

function riskLevel(score: number): EnsembleResult['riskLevel'] {
  if (score < 20) return 'safe';
  if (score < 40) return 'low';
  if (score < 60) return 'medium';
  if (score < 80) return 'high';
  return 'critical';
}

function recommendation(level: EnsembleResult['riskLevel']): string {
  const map: Record<EnsembleResult['riskLevel'], string> = {
    safe: 'Email appears legitimate. No action required.',
    low: 'Low risk detected. Exercise normal caution.',
    medium: 'Moderate risk. Verify sender identity before acting on any links.',
    high: 'High risk of phishing. Do not click links or download attachments.',
    critical: 'Almost certainly phishing. Delete immediately and report to security team.',
  };
  return map[level];
}

export function runEnsemble(inputs: EnsembleInputs): EnsembleResult {
  const authentication = authScore(inputs.spfResult, inputs.dkimResult, inputs.dmarcResult);
  const contentAnalysis = (inputs.headerScore + inputs.bodyScore + inputs.attachmentScore) / 3;
  const reputation = (repScoreToRisk(inputs.senderRepScore) + repScoreToRisk(inputs.domainRepScore)) / 2;
  const mlClassifier = inputs.mlScore * 100;
  const anomalyDetection = inputs.anomalyScore * 100;

  // Weighted combination
  const overallScore =
    authentication * 0.3 +
    contentAnalysis * 0.25 +
    reputation * 0.2 +
    mlClassifier * 0.15 +
    anomalyDetection * 0.1;

  const level = riskLevel(overallScore);

  const confidence = Math.min(
    0.5 + Math.abs(overallScore - 50) / 100,
    0.99,
  );

  return {
    overallScore,
    riskLevel: level,
    confidence,
    breakdown: { authentication, contentAnalysis, reputation, mlClassifier, anomalyDetection },
    recommendation: recommendation(level),
  };
}
