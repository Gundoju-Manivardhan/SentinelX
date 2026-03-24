/**
 * Shared DNS mock for unit tests.
 * Must be imported before any module that calls lookupTxtRecords.
 * Patches dns.resolveTxt once; all test suites share the same mock store.
 */
import dns from 'dns/promises';

type ResolveTxt = (domain: string) => Promise<string[][]>;

let mockRecords: Record<string, string[][]> = {};

(dns as unknown as { resolveTxt: ResolveTxt }).resolveTxt = async (
  domain: string,
): Promise<string[][]> => {
  if (domain in mockRecords) return mockRecords[domain];
  return [];
};

export function setMockTxt(records: Record<string, string[][]>): void {
  mockRecords = records;
}

export function clearMockTxt(): void {
  mockRecords = {};
}
