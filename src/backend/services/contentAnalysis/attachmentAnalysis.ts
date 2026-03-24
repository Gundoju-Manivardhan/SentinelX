import type { Attachment } from '../emailParser.js';

export interface SuspiciousAttachment {
  filename: string;
  reason: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
}

export interface AttachmentAnalysisResult {
  suspiciousAttachments: SuspiciousAttachment[];
  malwareIndicators: string[];
  score: number;
  details: string[];
}

const DANGEROUS_EXTENSIONS = new Set([
  'exe', 'bat', 'cmd', 'com', 'scr', 'pif', 'vbs', 'vbe', 'js', 'jse',
  'ws', 'wsf', 'wsc', 'wsh', 'ps1', 'ps1xml', 'ps2', 'ps2xml', 'psc1',
  'psc2', 'msh', 'msh1', 'msh2', 'inf', 'msi', 'msp', 'hta', 'cpl', 'dll',
  'reg', 'jar', 'app', 'deb', 'rpm',
]);

const MACRO_EXTENSIONS = new Set([
  'docm', 'dotm', 'xlsm', 'xltm', 'xlam', 'pptm', 'potm', 'ppam', 'sldm',
]);

const ARCHIVE_EXTENSIONS = new Set(['zip', 'rar', '7z', 'tar', 'gz', 'bz2', 'iso', 'img']);

const SUSPICIOUS_MIME_PAIRS: Array<[string, string]> = [
  ['application/pdf', 'exe'],
  ['image/jpeg', 'exe'],
  ['image/png', 'exe'],
  ['text/plain', 'exe'],
];

function getExtension(filename: string): string {
  return filename.split('.').pop()?.toLowerCase() ?? '';
}

function getAllExtensions(filename: string): string[] {
  return filename.split('.').slice(1).map((e) => e.toLowerCase());
}

function isDoubleExtension(filename: string): boolean {
  const exts = getAllExtensions(filename);
  if (exts.length < 2) return false;
  const last = exts[exts.length - 1];
  const secondLast = exts[exts.length - 2];
  return DANGEROUS_EXTENSIONS.has(last) && secondLast !== last;
}

export function analyzeAttachments(attachments: Attachment[]): AttachmentAnalysisResult {
  const suspiciousAttachments: SuspiciousAttachment[] = [];
  const malwareIndicators: string[] = [];
  const details: string[] = [];
  let score = 0;

  for (const att of attachments) {
    const ext = getExtension(att.filename);

    if (DANGEROUS_EXTENSIONS.has(ext)) {
      suspiciousAttachments.push({
        filename: att.filename,
        reason: `Dangerous file extension: .${ext}`,
        severity: 'critical',
      });
      malwareIndicators.push(`Executable attachment: ${att.filename}`);
      score += 40;
      details.push(`Dangerous attachment: ${att.filename}`);
    } else if (MACRO_EXTENSIONS.has(ext)) {
      suspiciousAttachments.push({
        filename: att.filename,
        reason: `Macro-enabled Office document: .${ext}`,
        severity: 'high',
      });
      malwareIndicators.push(`Macro-enabled document: ${att.filename}`);
      score += 25;
      details.push(`Macro-enabled Office file: ${att.filename}`);
    } else if (ARCHIVE_EXTENSIONS.has(ext)) {
      suspiciousAttachments.push({
        filename: att.filename,
        reason: `Archive file may contain malware: .${ext}`,
        severity: 'medium',
      });
      score += 10;
      details.push(`Archive attachment: ${att.filename}`);
    }

    if (isDoubleExtension(att.filename)) {
      suspiciousAttachments.push({
        filename: att.filename,
        reason: 'Double extension detected – likely obfuscation',
        severity: 'critical',
      });
      malwareIndicators.push(`Double extension: ${att.filename}`);
      score += 35;
      details.push(`Double extension obfuscation: ${att.filename}`);
    }

    // MIME type vs extension mismatch
    for (const [mime, dangerousExt] of SUSPICIOUS_MIME_PAIRS) {
      if (att.contentType.startsWith(mime) && ext === dangerousExt) {
        suspiciousAttachments.push({
          filename: att.filename,
          reason: `MIME/extension mismatch: ${att.contentType} but .${ext}`,
          severity: 'high',
        });
        malwareIndicators.push(`MIME mismatch: ${att.filename}`);
        score += 20;
        break;
      }
    }
  }

  return {
    suspiciousAttachments,
    malwareIndicators,
    score: Math.min(score, 100),
    details,
  };
}
