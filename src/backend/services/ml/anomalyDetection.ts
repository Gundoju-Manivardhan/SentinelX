export interface EmailFeatures {
  wordCount: number;
  linkCount: number;
  attachmentCount: number;
  urgencyScore: number;
  subjectLength: number;
  htmlRatio: number;
  uniqueDomainCount: number;
}

export interface BaselineData {
  wordCount: number;
  linkCount: number;
  attachmentCount: number;
  urgencyScore: number;
  subjectLength: number;
  htmlRatio: number;
  uniqueDomainCount: number;
}

export interface Anomaly {
  feature: string;
  observed: number;
  expected: number;
  zScore: number;
  description: string;
}

export interface AnomalyResult {
  anomalyScore: number;
  anomalies: Anomaly[];
  isAnomalous: boolean;
}

const DEFAULT_BASELINE: BaselineData = {
  wordCount: 200,
  linkCount: 3,
  attachmentCount: 0.5,
  urgencyScore: 10,
  subjectLength: 40,
  htmlRatio: 0.5,
  uniqueDomainCount: 2,
};

const DEFAULT_STD_DEV: BaselineData = {
  wordCount: 150,
  linkCount: 4,
  attachmentCount: 1,
  urgencyScore: 15,
  subjectLength: 20,
  htmlRatio: 0.3,
  uniqueDomainCount: 2,
};

const ANOMALY_THRESHOLD = 2.5;

function zScore(value: number, mean: number, std: number): number {
  if (std === 0) return 0;
  return Math.abs((value - mean) / std);
}

// Simplified Isolation Forest scoring
function isolationScore(features: EmailFeatures, baseline: BaselineData): number {
  const keys = Object.keys(features) as (keyof EmailFeatures)[];
  let totalDeviation = 0;
  for (const key of keys) {
    const std = DEFAULT_STD_DEV[key] ?? 1;
    totalDeviation += zScore(features[key], baseline[key] ?? 0, std);
  }
  return Math.min(totalDeviation / keys.length / ANOMALY_THRESHOLD, 1);
}

export function detectAnomalies(
  emailFeatures: EmailFeatures,
  baseline: BaselineData | null,
): AnomalyResult {
  const bl = baseline ?? DEFAULT_BASELINE;
  const anomalies: Anomaly[] = [];
  const keys = Object.keys(emailFeatures) as (keyof EmailFeatures)[];

  for (const key of keys) {
    const std = DEFAULT_STD_DEV[key] ?? 1;
    const z = zScore(emailFeatures[key], bl[key] ?? 0, std);
    if (z > ANOMALY_THRESHOLD) {
      anomalies.push({
        feature: key,
        observed: emailFeatures[key],
        expected: bl[key] ?? 0,
        zScore: z,
        description: `${key} deviates significantly from baseline (z=${z.toFixed(2)})`,
      });
    }
  }

  const anomalyScore = isolationScore(emailFeatures, bl);
  return {
    anomalyScore,
    anomalies,
    isAnomalous: anomalies.length > 1 || anomalyScore > 0.6,
  };
}
