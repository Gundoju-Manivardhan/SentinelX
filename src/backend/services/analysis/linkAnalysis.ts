import { logger } from '../../utils/logger.js';

export interface AnalyzedLink {
  url: string;
  displayText: string;
  isSuspicious: boolean;
  reasons: string[];
  redirectCount: number;
}

export interface RedirectChain {
  original: string;
  chain: string[];
}

export interface LinkAnalysisResult {
  links: AnalyzedLink[];
  suspiciousLinks: AnalyzedLink[];
  redirectChains: RedirectChain[];
  score: number;
  details: string[];
}

const URL_SHORTENERS = [
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'shorturl.at',
  'buff.ly', 'dlvr.it', 'ift.tt', 'rb.gy', 'cutt.ly', 'tiny.cc',
];

const SUSPICIOUS_TLDS = new Set(['xyz', 'top', 'click', 'link', 'gq', 'ml', 'cf', 'ga', 'tk']);

function isIpUrl(url: string): boolean {
  return /https?:\/\/\d{1,3}(\.\d{1,3}){3}/.test(url);
}

function isDangerousScheme(url: string): boolean {
  return /^(javascript:|data:|vbscript:)/i.test(url);
}

function isShortenerUrl(url: string): boolean {
  try {
    const host = new URL(url).hostname.toLowerCase();
    return URL_SHORTENERS.some((s) => host === s || host.endsWith(`.${s}`));
  } catch {
    return false;
  }
}

function hasSuspiciousTld(url: string): boolean {
  try {
    const host = new URL(url).hostname;
    const tld = host.split('.').pop()?.toLowerCase() ?? '';
    return SUSPICIOUS_TLDS.has(tld);
  } catch {
    return false;
  }
}

function isDisplayTextMismatch(href: string, display: string): boolean {
  if (!display || !/https?:\/\//i.test(display)) return false;
  try {
    return new URL(href).hostname !== new URL(display).hostname;
  } catch {
    return true;
  }
}

function extractLinksFromText(text: string): Array<{ url: string; displayText: string }> {
  const urlRegex = /https?:\/\/[^\s<>"'()]+/gi;
  const matches = text.match(urlRegex) ?? [];
  return [...new Set(matches)].map((url) => ({ url, displayText: '' }));
}

function extractLinksFromHtml(html: string): Array<{ url: string; displayText: string }> {
  const links: Array<{ url: string; displayText: string }> = [];
  const anchorRegex = /<a\s[^>]*href=["']([^"']+)["'][^>]*>([\s\S]*?)<\/a>/gi;
  let match: RegExpExecArray | null;
  while ((match = anchorRegex.exec(html)) !== null) {
    const url = match[1].trim();
    const displayText = match[2].replace(/</g, ' ').replace(/>/g, ' ').replace(/\s+/g, ' ').trim();
    links.push({ url, displayText });
  }
  return links;
}

function analyzeLink(url: string, displayText: string): AnalyzedLink {
  const reasons: string[] = [];

  if (isDangerousScheme(url)) reasons.push('Dangerous URL scheme');
  if (isIpUrl(url)) reasons.push('IP-based URL (no domain)');
  if (isShortenerUrl(url)) reasons.push('URL shortener detected');
  if (hasSuspiciousTld(url)) reasons.push('Suspicious TLD');
  if (isDisplayTextMismatch(url, displayText)) reasons.push('Display text URL differs from actual URL');

  return {
    url,
    displayText,
    isSuspicious: reasons.length > 0,
    reasons,
    redirectCount: 0,
  };
}

export async function analyzeLinks(
  emailBody: string,
  htmlBody: string,
): Promise<LinkAnalysisResult> {
  try {
    const textLinks = extractLinksFromText(emailBody);
    const htmlLinks = extractLinksFromHtml(htmlBody ?? '');

    const allLinkMap = new Map<string, { url: string; displayText: string }>();
    for (const l of [...textLinks, ...htmlLinks]) {
      if (!allLinkMap.has(l.url)) allLinkMap.set(l.url, l);
    }

    const links: AnalyzedLink[] = [];
    for (const { url, displayText } of allLinkMap.values()) {
      links.push(analyzeLink(url, displayText));
    }

    const suspiciousLinks = links.filter((l) => l.isSuspicious);
    const details: string[] = [];

    if (suspiciousLinks.length > 0)
      details.push(`${suspiciousLinks.length} suspicious links detected`);
    if (links.some((l) => isIpUrl(l.url)))
      details.push('IP-based URLs found – bypassing domain reputation');
    if (links.some((l) => isShortenerUrl(l.url)))
      details.push('URL shorteners used – destination obscured');

    const score = Math.min(
      suspiciousLinks.length * 15 + (suspiciousLinks.length > 3 ? 20 : 0),
      100,
    );

    return { links, suspiciousLinks, redirectChains: [], score, details };
  } catch (err) {
    logger.error('analyzeLinks error', err);
    return { links: [], suspiciousLinks: [], redirectChains: [], score: 0, details: [] };
  }
}
