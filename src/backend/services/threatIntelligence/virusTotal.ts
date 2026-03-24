import axios from 'axios';
import { logger } from '../../utils/logger.js';

export interface VTResult {
  malicious: number;
  suspicious: number;
  harmless: number;
  undetected: number;
  totalEngines: number;
  isThreatened: boolean;
  permalink: string;
}

const UNAVAILABLE: VTResult = {
  malicious: 0,
  suspicious: 0,
  harmless: 0,
  undetected: 0,
  totalEngines: 0,
  isThreatened: false,
  permalink: '',
};

function parseStats(stats: Record<string, number>): Omit<VTResult, 'isThreatened' | 'permalink'> {
  const malicious = stats['malicious'] ?? 0;
  const suspicious = stats['suspicious'] ?? 0;
  const harmless = stats['harmless'] ?? 0;
  const undetected = stats['undetected'] ?? 0;
  const totalEngines = malicious + suspicious + harmless + undetected;
  return { malicious, suspicious, harmless, undetected, totalEngines };
}

export async function checkUrlWithVirusTotal(
  url: string,
  apiKey: string,
): Promise<VTResult> {
  if (!apiKey) {
    logger.warn('VirusTotal API key not provided');
    return UNAVAILABLE;
  }

  try {
    // Encode URL in base64url (VT API requirement)
    const encoded = Buffer.from(url).toString('base64').replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_');

    const response = await axios.get<{ data: { attributes: { last_analysis_stats: Record<string, number>; permalink?: string } } }>(
      `https://www.virustotal.com/api/v3/urls/${encoded}`,
      {
        headers: { 'x-apikey': apiKey },
        timeout: 10000,
      },
    );

    const attrs = response.data.data.attributes;
    const stats = parseStats(attrs.last_analysis_stats);
    return {
      ...stats,
      isThreatened: stats.malicious > 2,
      permalink: attrs.permalink ?? `https://www.virustotal.com/gui/url/${encoded}`,
    };
  } catch (err) {
    if (axios.isAxiosError(err) && err.response?.status === 429) {
      logger.warn('VirusTotal rate limit hit');
    } else if (axios.isAxiosError(err) && err.response?.status === 404) {
      logger.debug('URL not yet analysed by VirusTotal');
    } else {
      logger.error('VirusTotal URL check error', err);
    }
    return UNAVAILABLE;
  }
}

export async function checkFileHashWithVirusTotal(
  hash: string,
  apiKey: string,
): Promise<VTResult> {
  if (!apiKey) {
    logger.warn('VirusTotal API key not provided');
    return UNAVAILABLE;
  }

  try {
    const response = await axios.get<{ data: { attributes: { last_analysis_stats: Record<string, number> } } }>(
      `https://www.virustotal.com/api/v3/files/${hash}`,
      {
        headers: { 'x-apikey': apiKey },
        timeout: 10000,
      },
    );

    const attrs = response.data.data.attributes;
    const stats = parseStats(attrs.last_analysis_stats);
    return {
      ...stats,
      isThreatened: stats.malicious > 2,
      permalink: `https://www.virustotal.com/gui/file/${hash}`,
    };
  } catch (err) {
    if (axios.isAxiosError(err) && err.response?.status === 429) {
      logger.warn('VirusTotal rate limit hit');
    } else if (axios.isAxiosError(err) && err.response?.status === 404) {
      logger.debug('Hash not found in VirusTotal');
    } else {
      logger.error('VirusTotal hash check error', err);
    }
    return UNAVAILABLE;
  }
}
