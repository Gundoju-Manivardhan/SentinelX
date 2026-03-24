import { lookupTxtRecords } from '../../utils/dnsLookup.js';
import { logger } from '../../utils/logger.js';

export interface SPFResult {
  result: 'pass' | 'fail' | 'softfail' | 'neutral' | 'none' | 'permerror' | 'temperror';
  explanation: string;
  lookupCount: number;
}

function ipInCidr(ip: string, cidr: string): boolean {
  try {
    const [network, prefixStr] = cidr.split('/');
    const prefix = prefixStr ? parseInt(prefixStr, 10) : 32;

    if (ip.includes(':') || network.includes(':')) {
      // Simplified IPv6: only match exact address when no prefix given
      return ip === network;
    }

    const ipParts = ip.split('.').map(Number);
    const netParts = network.split('.').map(Number);
    if (ipParts.length !== 4 || netParts.length !== 4) return false;

    const ipNum =
      (ipParts[0] << 24) | (ipParts[1] << 16) | (ipParts[2] << 8) | ipParts[3];
    const netNum =
      (netParts[0] << 24) | (netParts[1] << 16) | (netParts[2] << 8) | netParts[3];
    const mask = prefix === 0 ? 0 : ~0 << (32 - prefix);

    return (ipNum & mask) === (netNum & mask);
  } catch {
    return false;
  }
}

function parseSpfRecord(txt: string): string[] {
  return txt.replace(/^v=spf1\s*/i, '').trim().split(/\s+/);
}

async function evaluateSPF(
  senderIP: string,
  domain: string,
  lookupCount: { n: number },
): Promise<'pass' | 'fail' | 'softfail' | 'neutral' | 'none' | 'permerror' | 'temperror'> {
  if (lookupCount.n >= 10) return 'permerror';
  lookupCount.n++;

  const txtRecords = await lookupTxtRecords(domain);
  const spfRecord = txtRecords.find((r) => r.toLowerCase().startsWith('v=spf1'));

  if (!spfRecord) return 'none';

  const mechanisms = parseSpfRecord(spfRecord);

  for (const mech of mechanisms) {
    const qualifier = /^([+\-~?])/.test(mech) ? mech[0] : '+';
    const term = mech.replace(/^[+\-~?]/, '').toLowerCase();

    const resultFor = (q: string): 'pass' | 'fail' | 'softfail' | 'neutral' => {
      if (q === '+') return 'pass';
      if (q === '-') return 'fail';
      if (q === '~') return 'softfail';
      return 'neutral';
    };

    if (term === 'all') return resultFor(qualifier);

    if (term.startsWith('ip4:')) {
      const cidr = term.slice(4);
      if (ipInCidr(senderIP, cidr)) return resultFor(qualifier);
      continue;
    }

    if (term.startsWith('ip6:')) {
      const cidr = term.slice(4);
      if (ipInCidr(senderIP, cidr)) return resultFor(qualifier);
      continue;
    }

    if (term.startsWith('include:')) {
      const includeDomain = term.slice(8);
      const subResult = await evaluateSPF(senderIP, includeDomain, lookupCount);
      if (subResult === 'pass') return resultFor(qualifier);
      if (subResult === 'permerror' || subResult === 'temperror') return subResult;
      continue;
    }

    if (term.startsWith('redirect=')) {
      const redirectDomain = term.slice(9);
      return evaluateSPF(senderIP, redirectDomain, lookupCount);
    }
  }

  return 'neutral';
}

export async function validateSPF(
  senderIP: string,
  domain: string,
  _fromEmail: string,
): Promise<SPFResult> {
  const lookupCount = { n: 0 };
  try {
    const result = await evaluateSPF(senderIP, domain, lookupCount);
    const explanations: Record<string, string> = {
      pass: 'SPF authentication passed',
      fail: 'SPF authentication failed – sender not authorised',
      softfail: 'SPF soft-fail – sender may not be authorised',
      neutral: 'SPF neutral – no assertion about sender',
      none: 'No SPF record found',
      permerror: 'SPF permanent error (too many lookups or misconfiguration)',
      temperror: 'SPF temporary error',
    };
    return {
      result,
      explanation: explanations[result] ?? 'Unknown',
      lookupCount: lookupCount.n,
    };
  } catch (err) {
    logger.error('SPF validation error', err);
    return { result: 'temperror', explanation: 'Temporary error during SPF check', lookupCount: lookupCount.n };
  }
}
