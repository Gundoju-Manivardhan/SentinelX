/**
 * Body analysis unit tests.
 * analyzeBody is a pure function; no mocking required.
 */
import assert from 'node:assert/strict';
import { analyzeBody } from '../backend/services/contentAnalysis/bodyAnalysis.js';

function pass(name: string): void {
  console.log(`  ✓ ${name}`);
}

function fail(name: string, err: unknown): void {
  console.error(`  ✗ ${name}: ${err instanceof Error ? err.message : String(err)}`);
  throw err;
}

// --- Test cases ---------------------------------------------------------------

function testDetectPhishingKeywordsUrgent(): void {
  const name = 'detectPhishingKeywords – "urgent" subject triggers keyword detection';
  try {
    const result = analyzeBody('', '', 'URGENT: action required immediately');
    assert.ok(result.urgencyScore > 0, 'urgencyScore should be positive');
    pass(name);
  } catch (e) { fail(name, e); }
}

function testDetectPhishingKeywordVerifyAccount(): void {
  const name = 'detectPhishingKeywords – "verify your account" in body';
  try {
    const result = analyzeBody('Please verify your account now.', '', 'Hello');
    assert.ok(result.phishingKeywords.includes('verify your account'), 'phishingKeywords should contain verify your account');
    assert.ok(result.score > 0);
    pass(name);
  } catch (e) { fail(name, e); }
}

function testDetectPhishingKeywordClickHere(): void {
  const name = 'detectPhishingKeywords – "click here" flagged';
  try {
    const result = analyzeBody('click here to update your information', '', 'Notice');
    assert.ok(result.phishingKeywords.includes('click here'));
    assert.ok(result.phishingKeywords.includes('update your information'));
    pass(name);
  } catch (e) { fail(name, e); }
}

function testDetectPhishingKeywordPasswordExpired(): void {
  const name = 'detectPhishingKeywords – "password" keyword detected';
  try {
    const result = analyzeBody('Your password expired. Please log in.', '', 'Password Notice');
    assert.ok(result.phishingKeywords.includes('password'));
    pass(name);
  } catch (e) { fail(name, e); }
}

function testCalculateUrgencyScoreHigh(): void {
  const name = 'calculateUrgencyScore – high urgency text scores higher';
  try {
    const high = analyzeBody(
      'URGENT action required immediately. Act now! Your account will be suspended. Last chance within 24 hours.',
      '',
      'Important notice – respond immediately',
    );
    const low = analyzeBody('Thanks for your purchase.', '', 'Order confirmation');
    assert.ok(high.urgencyScore > low.urgencyScore, 'high urgency text should score higher');
    assert.ok(high.urgencyScore > 30, 'high urgency text should have a meaningful score');
    pass(name);
  } catch (e) { fail(name, e); }
}

function testCalculateUrgencyScoreLow(): void {
  const name = 'calculateUrgencyScore – plain business text has low urgency';
  try {
    const result = analyzeBody(
      'Please find attached the quarterly report for Q2.',
      '',
      'Q2 Report',
    );
    assert.ok(result.urgencyScore < 30, `urgencyScore should be low, got ${result.urgencyScore}`);
    pass(name);
  } catch (e) { fail(name, e); }
}

function testDetectImpersonationPayPal(): void {
  const name = 'detectImpersonation – PayPal brand detected';
  try {
    const result = analyzeBody('Sign in to your PayPal account.', '', 'PayPal Security Alert');
    assert.ok(result.impersonationScore > 0, 'impersonationScore should be positive');
    assert.ok(result.details.some((d) => /paypal/i.test(d)));
    pass(name);
  } catch (e) { fail(name, e); }
}

function testDetectImpersonationAmazon(): void {
  const name = 'detectImpersonation – Amazon brand detected';
  try {
    const result = analyzeBody('Your amazon order has been placed.', '', 'Amazon Order');
    assert.ok(result.impersonationScore > 0);
    pass(name);
  } catch (e) { fail(name, e); }
}

function testDetectImpersonationNetflix(): void {
  const name = 'detectImpersonation – Netflix brand detected';
  try {
    const result = analyzeBody('Update your netflix payment details.', '', 'Netflix Billing');
    assert.ok(result.impersonationScore > 0);
    pass(name);
  } catch (e) { fail(name, e); }
}

function testDetectImpersonationBankAccount(): void {
  const name = 'detectImpersonation – "bank account" flagged as phishing keyword';
  try {
    const result = analyzeBody('Confirm your bank account details now.', '', 'Bank Alert');
    assert.ok(result.phishingKeywords.includes('bank account'));
    pass(name);
  } catch (e) { fail(name, e); }
}

function testDetectImpersonationMultipleBrands(): void {
  const name = 'detectImpersonation – multiple brands increase impersonationScore';
  try {
    const single = analyzeBody('Your paypal account is suspended.', '', '');
    const multi = analyzeBody('Your paypal, amazon, and netflix accounts are at risk.', '', '');
    assert.ok(multi.impersonationScore > single.impersonationScore, 'more brands = higher score');
    pass(name);
  } catch (e) { fail(name, e); }
}

function testDetectSuspiciousLinksHrefMismatch(): void {
  const name = 'detectSuspiciousLinks – mismatched href vs display text URL';
  try {
    const html =
      '<a href="http://evil.com/login">http://paypal.com</a>';
    const result = analyzeBody('', html, 'Account Notice');
    assert.ok(result.suspiciousLinks.length > 0, 'mismatched link should be flagged');
    assert.ok(result.suspiciousLinks.includes('http://evil.com/login'));
    pass(name);
  } catch (e) { fail(name, e); }
}

function testDetectSuspiciousLinksIPBased(): void {
  const name = 'detectSuspiciousLinks – IP-based URL flagged';
  try {
    const html = '<a href="http://192.168.1.1/phish">Click here</a>';
    const result = analyzeBody('', html, '');
    assert.ok(result.suspiciousLinks.includes('http://192.168.1.1/phish'));
    pass(name);
  } catch (e) { fail(name, e); }
}

function testDetectSuspiciousLinksURLShortener(): void {
  const name = 'detectSuspiciousLinks – URL shortener in text body flagged';
  try {
    const result = analyzeBody('Visit http://bit.ly/xyz123 for details', '', '');
    assert.ok(result.suspiciousLinks.some((l) => l.includes('bit.ly')));
    pass(name);
  } catch (e) { fail(name, e); }
}

function testCountHTMLFormsZero(): void {
  const name = 'countHTMLForms – 0 forms in HTML';
  try {
    const result = analyzeBody('', '<p>Hello world</p>', '');
    assert.equal(result.formCount, 0);
    pass(name);
  } catch (e) { fail(name, e); }
}

function testCountHTMLFormsOne(): void {
  const name = 'countHTMLForms – 1 form tag';
  try {
    const html = '<form action="/login"><input type="password"></form>';
    const result = analyzeBody('', html, '');
    assert.equal(result.formCount, 1);
    assert.ok(result.score > 0);
    pass(name);
  } catch (e) { fail(name, e); }
}

function testCountHTMLFormsTwo(): void {
  const name = 'countHTMLForms – 2 form tags';
  try {
    const html =
      '<form action="/a"><input></form><p>text</p><form action="/b"><input></form>';
    const result = analyzeBody('', html, '');
    assert.equal(result.formCount, 2);
    pass(name);
  } catch (e) { fail(name, e); }
}

function testNoFalsePositivesPlainBusinessEmail(): void {
  const name = 'noFalsePositives – plain business email scores low';
  try {
    const result = analyzeBody(
      'Hi team, please find the meeting notes attached. Let me know if you have any questions.',
      '<p>Hi team, please find the meeting notes attached. Let me know if you have any questions.</p>',
      'Meeting notes – Q3 planning',
    );
    assert.ok(result.score < 20, `expected low score, got ${result.score}`);
    assert.equal(result.formCount, 0);
    assert.equal(result.suspiciousLinks.length, 0);
    pass(name);
  } catch (e) { fail(name, e); }
}

function testScoreIncreasesWithMoreSignals(): void {
  const name = 'score – accumulates with multiple phishing signals';
  try {
    const clean = analyzeBody('Hello, how are you?', '', 'Hi');
    const phishy = analyzeBody(
      'Urgent: verify your account password now or your bank account will be suspended.',
      '<form action="/steal"><input type="password"><a href="http://1.2.3.4/evil">http://paypal.com</a></form>',
      'URGENT – Account suspended',
    );
    assert.ok(phishy.score > clean.score, 'phishing email should score higher than clean email');
    assert.ok(phishy.score > 30, `expected high phishing score, got ${phishy.score}`);
    pass(name);
  } catch (e) { fail(name, e); }
}

// --- Entry point --------------------------------------------------------------
export function runTests(): void {
  console.log('Body Analysis Tests:');
  testDetectPhishingKeywordsUrgent();
  testDetectPhishingKeywordVerifyAccount();
  testDetectPhishingKeywordClickHere();
  testDetectPhishingKeywordPasswordExpired();
  testCalculateUrgencyScoreHigh();
  testCalculateUrgencyScoreLow();
  testDetectImpersonationPayPal();
  testDetectImpersonationAmazon();
  testDetectImpersonationNetflix();
  testDetectImpersonationBankAccount();
  testDetectImpersonationMultipleBrands();
  testDetectSuspiciousLinksHrefMismatch();
  testDetectSuspiciousLinksIPBased();
  testDetectSuspiciousLinksURLShortener();
  testCountHTMLFormsZero();
  testCountHTMLFormsOne();
  testCountHTMLFormsTwo();
  testNoFalsePositivesPlainBusinessEmail();
  testScoreIncreasesWithMoreSignals();
}
