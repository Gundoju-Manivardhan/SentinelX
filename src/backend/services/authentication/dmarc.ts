import { lookupTxtRecords } from '../../utils/dnsLookup.js';
import { logger } from '../../utils/logger.js';

export interface DMARCResult {
  result: 'pass' | 'fail' | 'none';
  policy: 'none' | 'quarantine' | 'reject';
  subdomainPolicy: string;
  percentage: number;
  reportEmail: string;
  explanation: string;
}

function parseDMARCRecord(record: string): Record<string, string> {
  const fields: Record<string, string> = {};
  for (const tag of record.split(';')) {
    const idx = tag.indexOf('=');
    if (idx === -1) continue;
    fields[tag.slice(0, idx).trim()] = tag.slice(idx + 1).trim();
  }
  return fields;
}

export async function checkDMARC(
  fromDomain: string,
  spfResult: string,
  dkimResult: string,
): Promise<DMARCResult> {
  const none: DMARCResult = {
    result: 'none',
    policy: 'none',
    subdomainPolicy: 'none',
    percentage: 100,
    reportEmail: '',
    explanation: 'No DMARC record found',
  };

  try {
    const txtRecords = await lookupTxtRecords(`_dmarc.${fromDomain}`);
    const dmarcRecord = txtRecords.find((r) => r.toLowerCase().startsWith('v=dmarc1'));
    if (!dmarcRecord) return none;

    const fields = parseDMARCRecord(dmarcRecord);
    const policy = (fields['p'] ?? 'none') as DMARCResult['policy'];
    const subdomainPolicy = fields['sp'] ?? policy;
    const percentage = parseInt(fields['pct'] ?? '100', 10);
    const reportEmail = fields['rua'] ?? '';

    const spfPass = spfResult === 'pass';
    const dkimPass = dkimResult === 'pass';

    // Relaxed alignment (default) – at least one of SPF or DKIM must pass
    const dmarcPass = spfPass || dkimPass;

    return {
      result: dmarcPass ? 'pass' : 'fail',
      policy,
      subdomainPolicy,
      percentage,
      reportEmail,
      explanation: dmarcPass
        ? `DMARC passed (policy=${policy})`
        : `DMARC failed (policy=${policy}) – SPF: ${spfResult}, DKIM: ${dkimResult}`,
    };
  } catch (err) {
    logger.error('DMARC check error', err);
    return { ...none, result: 'none', explanation: 'Error during DMARC check' };
  }
}
