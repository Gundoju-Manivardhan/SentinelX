import crypto from 'crypto';

export function verifyRSASignature(
  publicKey: string,
  data: Buffer,
  signature: Buffer,
): boolean {
  try {
    const verify = crypto.createVerify('RSA-SHA256');
    verify.update(data);
    return verify.verify(publicKey, signature);
  } catch {
    return false;
  }
}

export function hashContent(content: string, algorithm = 'sha256'): string {
  return crypto.createHash(algorithm).update(content, 'utf8').digest('hex');
}

export function decodeBase64(b64: string): Buffer {
  return Buffer.from(b64, 'base64');
}
