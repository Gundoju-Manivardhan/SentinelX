import dns from 'dns/promises';
import { logger } from './logger.js';

export async function lookupTxtRecords(domain: string): Promise<string[]> {
  try {
    const records = await dns.resolveTxt(domain);
    return records.map((r) => r.join(''));
  } catch (err) {
    logger.debug(`TXT lookup failed for ${domain}`, err);
    return [];
  }
}

export async function lookupMxRecords(domain: string): Promise<string[]> {
  try {
    const records = await dns.resolveMx(domain);
    return records.map((r) => r.exchange);
  } catch (err) {
    logger.debug(`MX lookup failed for ${domain}`, err);
    return [];
  }
}

export async function checkDomainExists(domain: string): Promise<boolean> {
  try {
    await dns.resolve(domain);
    return true;
  } catch {
    return false;
  }
}
