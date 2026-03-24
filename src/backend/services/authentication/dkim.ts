import crypto from 'crypto';
import { lookupTxtRecords } from '../../utils/dnsLookup.js';
import { logger } from '../../utils/logger.js';

export interface DKIMResult {
  result: 'pass' | 'fail' | 'none' | 'permerror' | 'temperror';
  selector: string;
  domain: string;
  algorithm: string;
  explanation: string;
}

interface DKIMSignature {
  v: string;
  a: string;
  b: string;
  bh: string;
  c: string;
  d: string;
  h: string;
  s: string;
  t?: string;
}

function parseDKIMSignature(header: string): DKIMSignature | null {
  try {
    const value = header.replace(/^dkim-signature:\s*/i, '').replace(/\r?\n\s+/g, ' ');
    const fields: Record<string, string> = {};
    for (const part of value.split(';')) {
      const idx = part.indexOf('=');
      if (idx === -1) continue;
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      fields[k] = v;
    }
    if (!fields['v'] || !fields['d'] || !fields['s'] || !fields['b'] || !fields['bh']) {
      return null;
    }
    return fields as unknown as DKIMSignature;
  } catch {
    return null;
  }
}

function extractPublicKeyFromDNS(dnsRecord: string): string | null {
  const match = /p=([A-Za-z0-9+/=]+)/.exec(dnsRecord);
  return match ? match[1] : null;
}

function canonicaliseHeaderRelaxed(headers: string[]): string {
  return headers
    .map((h) => {
      const colonIdx = h.indexOf(':');
      if (colonIdx === -1) return h.toLowerCase();
      const name = h.slice(0, colonIdx).toLowerCase().trim();
      const value = h
        .slice(colonIdx + 1)
        .replace(/\r?\n\s+/g, ' ')
        .trim();
      return `${name}:${value}`;
    })
    .join('\r\n') + '\r\n';
}

function canonicaliseBodyRelaxed(body: string): string {
  const lines = body.split(/\r?\n/);
  const processed = lines.map((line) => line.replace(/\s+/g, ' ').trimEnd());
  // Remove trailing empty lines
  while (processed.length > 0 && processed[processed.length - 1] === '') {
    processed.pop();
  }
  return processed.join('\r\n') + '\r\n';
}

export async function verifyDKIM(
  emailHeaders: string,
  _domain: string,
): Promise<DKIMResult> {
  const none: DKIMResult = {
    result: 'none',
    selector: '',
    domain: '',
    algorithm: '',
    explanation: 'No DKIM-Signature header found',
  };

  try {
    const headerLines = emailHeaders.split(/\r?\n/);
    const dkimHeaderLine = headerLines.find((l) =>
      l.toLowerCase().startsWith('dkim-signature:'),
    );
    if (!dkimHeaderLine) return none;

    const sig = parseDKIMSignature(dkimHeaderLine);
    if (!sig) {
      return { ...none, result: 'permerror', explanation: 'Could not parse DKIM-Signature' };
    }

    const txtRecords = await lookupTxtRecords(`${sig.s}._domainkey.${sig.d}`);
    const dkimRecord = txtRecords.find(
      (r) => r.includes('v=DKIM1') || r.includes('p='),
    );
    if (!dkimRecord) {
      return {
        result: 'fail',
        selector: sig.s,
        domain: sig.d,
        algorithm: sig.a,
        explanation: 'DKIM public key not found in DNS',
      };
    }

    const pubKeyB64 = extractPublicKeyFromDNS(dkimRecord);
    if (!pubKeyB64) {
      return {
        result: 'permerror',
        selector: sig.s,
        domain: sig.d,
        algorithm: sig.a,
        explanation: 'Could not extract public key from DNS record',
      };
    }

    const sigHeaderNames = sig.h.split(':').map((h) => h.trim().toLowerCase());
    const signedHeaders = sigHeaderNames.flatMap((name) => {
      const found = headerLines.filter(
        (l) => l.toLowerCase().startsWith(name + ':'),
      );
      return found.length ? [found[found.length - 1]] : [];
    });

    // Rebuild DKIM-Signature header without the b= value for verification
    const dkimForVerify = dkimHeaderLine.replace(/(b=)[A-Za-z0-9+/=]+/, '$1');
    signedHeaders.push(dkimForVerify);

    const [, emailBody] = emailHeaders.split(/\r?\n\r?\n/);
    const rawBody = emailBody ?? '';

    const canonScheme = (sig.c ?? 'simple/simple').split('/');
    const headerCanon = canonScheme[0] ?? 'simple';
    const bodyCanon = canonScheme[1] ?? 'simple';

    const canonHeader =
      headerCanon === 'relaxed'
        ? canonicaliseHeaderRelaxed(signedHeaders)
        : signedHeaders.join('\r\n') + '\r\n';

    const canonBody =
      bodyCanon === 'relaxed' ? canonicaliseBodyRelaxed(rawBody) : rawBody;

    // Verify body hash
    const bodyHashActual = crypto
      .createHash('sha256')
      .update(canonBody)
      .digest('base64');
    if (bodyHashActual !== sig.bh) {
      return {
        result: 'fail',
        selector: sig.s,
        domain: sig.d,
        algorithm: sig.a,
        explanation: 'DKIM body hash mismatch',
      };
    }

    const pubKeyPem = `-----BEGIN PUBLIC KEY-----\n${pubKeyB64}\n-----END PUBLIC KEY-----`;
    const verify = crypto.createVerify(
      sig.a.includes('sha256') ? 'RSA-SHA256' : 'RSA-SHA1',
    );
    verify.update(canonHeader);
    const signatureBuffer = Buffer.from(sig.b.replace(/\s+/g, ''), 'base64');

    const isValid = verify.verify(pubKeyPem, signatureBuffer);
    return {
      result: isValid ? 'pass' : 'fail',
      selector: sig.s,
      domain: sig.d,
      algorithm: sig.a,
      explanation: isValid
        ? 'DKIM signature verified successfully'
        : 'DKIM signature verification failed',
    };
  } catch (err) {
    logger.error('DKIM verification error', err);
    return {
      result: 'temperror',
      selector: '',
      domain: '',
      algorithm: '',
      explanation: 'Temporary error during DKIM verification',
    };
  }
}
