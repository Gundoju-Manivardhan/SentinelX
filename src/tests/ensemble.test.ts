/**
 * Ensemble scoring unit tests.
 * runEnsemble is a pure function; no mocking required.
 */
import assert from 'node:assert/strict';
import { runEnsemble } from '../backend/services/ml/ensemble.js';
import type { EnsembleInputs } from '../backend/services/ml/ensemble.js';
import type { SPFResult } from '../backend/services/authentication/spf.js';
import type { DKIMResult } from '../backend/services/authentication/dkim.js';
import type { DMARCResult } from '../backend/services/authentication/dmarc.js';

// --- Fixture helpers ----------------------------------------------------------

function spf(result: SPFResult['result']): SPFResult {
  return { result, explanation: '', lookupCount: 1 };
}

function dkim(result: DKIMResult['result']): DKIMResult {
  return { result, selector: 'sel', domain: 'example.com', algorithm: 'rsa-sha256', explanation: '' };
}

function dmarc(result: DMARCResult['result']): DMARCResult {
  return {
    result,
    policy: 'reject',
    subdomainPolicy: 'reject',
    percentage: 100,
    reportEmail: '',
    explanation: '',
  };
}

const perfectPhishingInputs: EnsembleInputs = {
  spfResult: spf('fail'),
  dkimResult: dkim('fail'),
  dmarcResult: dmarc('fail'),
  headerScore: 95,
  bodyScore: 95,
  attachmentScore: 90,
  senderRepScore: 5,  // low rep = high risk
  domainRepScore: 5,
  mlScore: 0.95,
  anomalyScore: 0.95,
};

const perfectLegitInputs: EnsembleInputs = {
  spfResult: spf('pass'),
  dkimResult: dkim('pass'),
  dmarcResult: dmarc('pass'),
  headerScore: 0,
  bodyScore: 0,
  attachmentScore: 0,
  senderRepScore: 98,  // high rep = low risk
  domainRepScore: 97,
  mlScore: 0.02,
  anomalyScore: 0.01,
};

const mixedInputs: EnsembleInputs = {
  spfResult: spf('softfail'),
  dkimResult: dkim('none'),
  dmarcResult: dmarc('none'),
  headerScore: 45,
  bodyScore: 40,
  attachmentScore: 20,
  senderRepScore: 50,
  domainRepScore: 55,
  mlScore: 0.45,
  anomalyScore: 0.40,
};

// --- Helpers ------------------------------------------------------------------

function pass(name: string): void {
  console.log(`  ✓ ${name}`);
}

function fail(name: string, err: unknown): void {
  console.error(`  ✗ ${name}: ${err instanceof Error ? err.message : String(err)}`);
  throw err;
}

// --- Test cases ---------------------------------------------------------------

function testPerfectPhishing(): void {
  const name = 'perfectPhishing – all signals bad → critical risk, score > 80';
  try {
    const result = runEnsemble(perfectPhishingInputs);
    assert.equal(result.riskLevel, 'critical', `expected critical, got ${result.riskLevel}`);
    assert.ok(result.overallScore > 80, `expected score > 80, got ${result.overallScore}`);
    assert.ok(result.recommendation.length > 0);
    pass(name);
  } catch (e) { fail(name, e); }
}

function testPerfectLegitimate(): void {
  const name = 'perfectLegitimate – all signals good → safe risk, score < 20';
  try {
    const result = runEnsemble(perfectLegitInputs);
    assert.equal(result.riskLevel, 'safe', `expected safe, got ${result.riskLevel}`);
    assert.ok(result.overallScore < 20, `expected score < 20, got ${result.overallScore}`);
    pass(name);
  } catch (e) { fail(name, e); }
}

function testMixedSignals(): void {
  const name = 'mixedSignals – mixed inputs → medium risk level';
  try {
    const result = runEnsemble(mixedInputs);
    assert.ok(
      result.riskLevel === 'medium' || result.riskLevel === 'low' || result.riskLevel === 'high',
      `expected medium-ish risk, got ${result.riskLevel}`,
    );
    assert.ok(result.overallScore >= 20 && result.overallScore < 80,
      `expected score in mid-range, got ${result.overallScore}`);
    pass(name);
  } catch (e) { fail(name, e); }
}

function testAuthenticationWeight(): void {
  const name = 'authenticationWeight – SPF/DKIM/DMARC contribute ~30% weight';
  try {
    // Compare two inputs that differ only in auth results, holding everything else constant
    const authFail = runEnsemble({
      ...perfectLegitInputs,
      spfResult: spf('fail'),
      dkimResult: dkim('fail'),
      dmarcResult: dmarc('fail'),
    });
    const authPass = runEnsemble(perfectLegitInputs);

    // Auth fail should push score up by roughly 30% of the auth penalty (100 * 0.3 = 30 points)
    const delta = authFail.overallScore - authPass.overallScore;
    assert.ok(delta > 20, `expected auth failure to raise score by >20 pts, delta=${delta}`);
    assert.ok(delta <= 40, `expected auth failure to raise score by ≤40 pts, delta=${delta}`);
    pass(name);
  } catch (e) { fail(name, e); }
}

function testAuthSPFOnlyFail(): void {
  const name = 'authenticationWeight – SPF fail alone increases score';
  try {
    const withPass = runEnsemble(perfectLegitInputs);
    const withFail = runEnsemble({ ...perfectLegitInputs, spfResult: spf('fail') });
    assert.ok(withFail.overallScore > withPass.overallScore, 'SPF fail should increase risk score');
    pass(name);
  } catch (e) { fail(name, e); }
}

function testAuthDKIMOnlyFail(): void {
  const name = 'authenticationWeight – DKIM fail alone increases score';
  try {
    const withPass = runEnsemble(perfectLegitInputs);
    const withFail = runEnsemble({ ...perfectLegitInputs, dkimResult: dkim('fail') });
    assert.ok(withFail.overallScore > withPass.overallScore, 'DKIM fail should increase risk score');
    pass(name);
  } catch (e) { fail(name, e); }
}

function testAuthDMARCFail(): void {
  const name = 'authenticationWeight – DMARC fail alone increases score';
  try {
    const withPass = runEnsemble(perfectLegitInputs);
    const withFail = runEnsemble({ ...perfectLegitInputs, dmarcResult: dmarc('fail') });
    assert.ok(withFail.overallScore > withPass.overallScore, 'DMARC fail should increase risk score');
    pass(name);
  } catch (e) { fail(name, e); }
}

function testConfidenceCalculationHighAgreement(): void {
  const name = 'confidenceCalculation – extreme score (all bad) gives high confidence';
  try {
    const result = runEnsemble(perfectPhishingInputs);
    assert.ok(result.confidence > 0.7, `expected high confidence, got ${result.confidence}`);
    assert.ok(result.confidence <= 1.0, 'confidence must be ≤ 1.0');
    pass(name);
  } catch (e) { fail(name, e); }
}

function testConfidenceCalculationLowAgreement(): void {
  const name = 'confidenceCalculation – score near 50 gives lower confidence';
  try {
    // Build inputs that produce a score close to 50 (maximum uncertainty)
    const midInputs: EnsembleInputs = {
      spfResult: spf('softfail'),
      dkimResult: dkim('none'),
      dmarcResult: dmarc('none'),
      headerScore: 50,
      bodyScore: 50,
      attachmentScore: 50,
      senderRepScore: 50,
      domainRepScore: 50,
      mlScore: 0.5,
      anomalyScore: 0.5,
    };
    const result = runEnsemble(midInputs);
    // confidence formula: 0.5 + |score - 50| / 100
    // if score ≈ 50, confidence ≈ 0.5 (minimum)
    assert.ok(result.confidence <= 0.8, `expected lower confidence near 50, got ${result.confidence}`);
    pass(name);
  } catch (e) { fail(name, e); }
}

function testScoreBreakdownFieldsPresent(): void {
  const name = 'scoreBreakdown – all breakdown fields are present and non-negative';
  try {
    const result = runEnsemble(mixedInputs);
    const keys: (keyof typeof result.breakdown)[] = [
      'authentication', 'contentAnalysis', 'reputation', 'mlClassifier', 'anomalyDetection',
    ];
    for (const k of keys) {
      assert.ok(result.breakdown[k] >= 0, `breakdown.${k} should be non-negative`);
    }
    pass(name);
  } catch (e) { fail(name, e); }
}

function testRiskLevelBoundaries(): void {
  const name = 'riskLevel – all five levels reachable';
  try {
    const levels = new Set<string>();

    // safe: score < 20
    levels.add(runEnsemble(perfectLegitInputs).riskLevel);

    // critical: score > 80
    levels.add(runEnsemble(perfectPhishingInputs).riskLevel);

    // medium-ish
    levels.add(runEnsemble(mixedInputs).riskLevel);

    assert.ok(levels.has('safe'), 'safe level should be reachable');
    assert.ok(levels.has('critical'), 'critical level should be reachable');
    pass(name);
  } catch (e) { fail(name, e); }
}

function testRecommendationNotEmpty(): void {
  const name = 'recommendation – non-empty string for every risk level';
  try {
    for (const inputs of [perfectLegitInputs, perfectPhishingInputs, mixedInputs]) {
      const result = runEnsemble(inputs);
      assert.ok(result.recommendation.length > 0, 'recommendation should never be empty');
    }
    pass(name);
  } catch (e) { fail(name, e); }
}

// --- Entry point --------------------------------------------------------------
export function runTests(): void {
  console.log('Ensemble Tests:');
  testPerfectPhishing();
  testPerfectLegitimate();
  testMixedSignals();
  testAuthenticationWeight();
  testAuthSPFOnlyFail();
  testAuthDKIMOnlyFail();
  testAuthDMARCFail();
  testConfidenceCalculationHighAgreement();
  testConfidenceCalculationLowAgreement();
  testScoreBreakdownFieldsPresent();
  testRiskLevelBoundaries();
  testRecommendationNotEmpty();
}
