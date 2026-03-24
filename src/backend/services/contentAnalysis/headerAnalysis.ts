import type { ParsedEmail } from '../emailParser.js';

export interface SpoofingIndicator {
  type: string;
  description: string;
  severity: 'low' | 'medium' | 'high';
}

export interface HeaderAnalysisResult {
  spoofingIndicators: SpoofingIndicator[];
  suspiciousHeaders: string[];
  headerChainValid: boolean;
  timeAnomaly: boolean;
  originCountry: string;
  score: number;
  details: string[];
}

const LOOKALIKE_BRANDS: Record<string, RegExp> = {
  paypal: /paypa[^l]|p4ypal|pay-pal/i,
  google: /g[0o][0o]gle|gooogle|g00gle/i,
  microsoft: /micros[0o]ft|m1crosoft/i,
  amazon: /amaz[0o]n|arnazon/i,
  apple: /app1e|appl3/i,
  facebook: /faceb[0o][0o]k|faceb00k/i,
  netflix: /netfl1x|netf1ix/i,
  dropbox: /dr[0o]pb[0o]x/i,
};

function checkLookalikeDomainsInStr(domain: string): string[] {
  const found: string[] = [];
  for (const [brand, pattern] of Object.entries(LOOKALIKE_BRANDS)) {
    if (pattern.test(domain)) found.push(brand);
  }
  return found;
}

function extractDomain(email: string): string {
  const match = /@([^>@\s]+)/.exec(email);
  return match ? match[1].toLowerCase() : '';
}

export function analyzeHeaders(parsedEmail: ParsedEmail): HeaderAnalysisResult {
  const spoofingIndicators: SpoofingIndicator[] = [];
  const suspiciousHeaders: string[] = [];
  const details: string[] = [];
  let score = 0;

  // Check reply-to != from
  if (
    parsedEmail.replyTo &&
    parsedEmail.from &&
    parsedEmail.replyTo !== parsedEmail.from
  ) {
    const fromDomain = extractDomain(parsedEmail.from);
    const replyDomain = extractDomain(parsedEmail.replyTo);
    if (fromDomain !== replyDomain) {
      spoofingIndicators.push({
        type: 'reply-to-mismatch',
        description: `Reply-To (${parsedEmail.replyTo}) differs from From (${parsedEmail.from})`,
        severity: 'medium',
      });
      score += 20;
      details.push('Reply-To domain differs from From domain');
    }
  }

  // Check return-path != from
  if (parsedEmail.returnPath && parsedEmail.from) {
    const fromDomain = extractDomain(parsedEmail.from);
    const rpDomain = extractDomain(parsedEmail.returnPath);
    if (rpDomain && fromDomain !== rpDomain) {
      spoofingIndicators.push({
        type: 'return-path-mismatch',
        description: `Return-Path domain (${rpDomain}) differs from From domain (${fromDomain})`,
        severity: 'medium',
      });
      score += 15;
      details.push('Return-Path domain differs from From domain');
    }
  }

  // Check display-name spoofing
  if (parsedEmail.fromName) {
    const nameContainsBrand = Object.keys(LOOKALIKE_BRANDS).find((brand) =>
      parsedEmail.fromName.toLowerCase().includes(brand),
    );
    const fromDomain = extractDomain(parsedEmail.from);
    if (nameContainsBrand && fromDomain && !fromDomain.includes(nameContainsBrand)) {
      spoofingIndicators.push({
        type: 'display-name-spoofing',
        description: `Display name mentions "${nameContainsBrand}" but sending domain is ${fromDomain}`,
        severity: 'high',
      });
      score += 30;
      details.push(`Display name impersonates ${nameContainsBrand}`);
    }
  }

  // Check lookalike domain in from address
  const fromDomain = extractDomain(parsedEmail.from);
  if (fromDomain) {
    const lookalikes = checkLookalikeDomainsInStr(fromDomain);
    for (const brand of lookalikes) {
      spoofingIndicators.push({
        type: 'lookalike-domain',
        description: `From domain "${fromDomain}" looks like "${brand}"`,
        severity: 'high',
      });
      score += 35;
      details.push(`Possible typosquat of ${brand} in sender domain`);
    }
  }

  // Missing Message-ID
  if (!parsedEmail.messageId) {
    suspiciousHeaders.push('Missing Message-ID header');
    score += 10;
    details.push('No Message-ID header present');
  }

  // Check header chain
  let headerChainValid = true;
  if (!parsedEmail.receivedChain || parsedEmail.receivedChain.length === 0) {
    headerChainValid = false;
    details.push('No Received headers found');
  }

  // Time anomaly – email dated in the future or >30 days old
  const emailDate = parsedEmail.date?.getTime() ?? Date.now();
  const now = Date.now();
  const timeAnomaly =
    emailDate > now + 5 * 60 * 1000 || emailDate < now - 30 * 24 * 60 * 60 * 1000;
  if (timeAnomaly) {
    score += 10;
    details.push('Email timestamp anomaly detected');
  }

  // Check for header injection patterns
  const headersStr = JSON.stringify(parsedEmail.headers);
  if (/\r|\n/.test(headersStr)) {
    suspiciousHeaders.push('Potential header injection detected');
    score += 25;
    details.push('Header injection pattern found');
  }

  return {
    spoofingIndicators,
    suspiciousHeaders,
    headerChainValid,
    timeAnomaly,
    originCountry: 'unknown',
    score: Math.min(score, 100),
    details,
  };
}
