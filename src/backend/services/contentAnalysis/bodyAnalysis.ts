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

const URGENCY_PHRASES = [
  'urgent', 'immediately', 'action required', 'account suspended',
  'verify now', 'expires today', 'limited time', 'act now',
  'last chance', 'important notice', '24 hours', 'respond immediately',
];

const PHISHING_KEYWORDS = [
  'password', 'credential', 'login', 'sign in', 'bank account',
  'credit card', 'social security', 'ssn', 'verify your account',
  'confirm your identity', 'unusual activity', 'suspicious activity',
  'click here', 'click the link', 'update your information',
];

const THREAT_PHRASES = [
  'account will be closed', 'account has been compromised', 'legal action',
  'law enforcement', 'suspended', 'disabled', 'blocked', 'terminated',
];

const IMPERSONATION_BRANDS = [
  'paypal', 'amazon', 'microsoft', 'google', 'apple', 'facebook',
  'netflix', 'chase', 'bank of america', 'wells fargo', 'irs', 'fedex', 'ups',
  'dhl', 'dropbox', 'linkedin', 'twitter', 'instagram',
];

function extractLinks(text: string): string[] {
  const urlRegex = /https?:\/\/[^\s<>"]+/gi;
  return Array.from(new Set(text.match(urlRegex) ?? []));
}

function extractHtmlLinks(html: string): Array<{ href: string; text: string }> {
  const links: Array<{ href: string; text: string }> = [];
  const anchorRegex = /<a\s[^>]*href=["']([^"']+)["'][^>]*>(.*?)<\/a>/gi;
  let match: RegExpExecArray | null;
  while ((match = anchorRegex.exec(html)) !== null) {
    links.push({ href: match[1], text: match[2].replace(/</g, ' ').replace(/>/g, ' ').replace(/\s+/g, ' ').trim() });
  }
  return links;
}

function isSuspiciousLink(href: string, displayText: string): boolean {
  if (/^(javascript:|data:)/i.test(href)) return true;
  // IP-based URL
  if (/https?:\/\/\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/.test(href)) return true;
  // URL shorteners
  if (/bit\.ly|tinyurl|t\.co|goo\.gl|ow\.ly|shorturl/i.test(href)) return true;
  // Mismatch between display text URL and href
  if (displayText && /https?:\/\//i.test(displayText)) {
    try {
      const hrefHost = new URL(href).hostname;
      const textHost = new URL(displayText).hostname;
      if (hrefHost !== textHost) return true;
    } catch {
      // non-parseable, flag as suspicious
      return true;
    }
  }
  return false;
}

function countForms(html: string): number {
  return (html.match(/<form\b/gi) ?? []).length;
}

function countExternalImages(html: string): number {
  const imgRegex = /<img\s[^>]*src=["'](https?:\/\/[^"']+)["'][^>]*>/gi;
  const matches = html.match(imgRegex) ?? [];
  return matches.length;
}

export function analyzeBody(
  textBody: string,
  htmlBody: string,
  subject: string,
): BodyAnalysisResult {
  const combinedText = `${subject} ${textBody}`.toLowerCase();
  const details: string[] = [];

  const phishingKeywords = PHISHING_KEYWORDS.filter((kw) =>
    combinedText.includes(kw),
  );

  const urgencyMatches = URGENCY_PHRASES.filter((p) => combinedText.includes(p));
  const urgencyScore = Math.min((urgencyMatches.length / URGENCY_PHRASES.length) * 100, 100);

  const threatMatches = THREAT_PHRASES.filter((p) => combinedText.includes(p));
  const threatScore = Math.min((threatMatches.length / THREAT_PHRASES.length) * 100, 100);

  const impersonationMatches = IMPERSONATION_BRANDS.filter((b) => combinedText.includes(b));
  const impersonationScore = Math.min(impersonationMatches.length * 20, 100);

  const textLinks = extractLinks(textBody);
  const htmlLinks = htmlBody ? extractHtmlLinks(htmlBody) : [];
  const suspiciousLinks: string[] = [];

  for (const link of htmlLinks) {
    if (isSuspiciousLink(link.href, link.text)) {
      suspiciousLinks.push(link.href);
    }
  }
  for (const link of textLinks) {
    if (isSuspiciousLink(link, '') && !suspiciousLinks.includes(link)) {
      suspiciousLinks.push(link);
    }
  }

  const linkCount = textLinks.length + htmlLinks.length;
  const formCount = htmlBody ? countForms(htmlBody) : 0;
  const externalImages = htmlBody ? countExternalImages(htmlBody) : 0;

  if (phishingKeywords.length > 0) details.push(`Phishing keywords: ${phishingKeywords.join(', ')}`);
  if (urgencyMatches.length > 0) details.push(`Urgency phrases: ${urgencyMatches.join(', ')}`);
  if (threatMatches.length > 0) details.push(`Threat phrases: ${threatMatches.join(', ')}`);
  if (impersonationMatches.length > 0) details.push(`Brand impersonation: ${impersonationMatches.join(', ')}`);
  if (suspiciousLinks.length > 0) details.push(`Suspicious links found: ${suspiciousLinks.length}`);
  if (formCount > 0) details.push(`HTML forms detected: ${formCount}`);
  if (externalImages > 0) details.push(`External images: ${externalImages}`);

  const score = Math.min(
    phishingKeywords.length * 5 +
      urgencyScore * 0.3 +
      threatScore * 0.3 +
      impersonationScore * 0.3 +
      suspiciousLinks.length * 8 +
      formCount * 15 +
      externalImages * 2,
    100,
  );

  return {
    phishingKeywords,
    urgencyScore,
    threatScore,
    impersonationScore,
    linkCount,
    suspiciousLinks,
    externalImages,
    formCount,
    score,
    details,
  };
}
