import { simpleParser, AddressObject, Attachment as MailAttachment } from 'mailparser';
import crypto from 'crypto';
import { logger } from '../utils/logger.js';

export interface Attachment {
  filename: string;
  contentType: string;
  size: number;
  checksum: string;
}

export interface ParsedEmail {
  from: string;
  fromName: string;
  to: string[];
  cc: string[];
  subject: string;
  date: Date;
  messageId: string;
  headers: Record<string, string>;
  textBody: string;
  htmlBody: string;
  attachments: Attachment[];
  receivedChain: string[];
  replyTo: string;
  returnPath: string;
}

function extractAddresses(obj: AddressObject | AddressObject[] | undefined): string[] {
  if (!obj) return [];
  const list = Array.isArray(obj) ? obj : [obj];
  return list.flatMap((a) => a.value.map((v) => v.address ?? '').filter(Boolean));
}

function processAttachment(att: MailAttachment): Attachment {
  const content = att.content;
  const checksum = content
    ? crypto.createHash('sha256').update(content).digest('hex')
    : '';
  return {
    filename: att.filename ?? 'unknown',
    contentType: att.contentType ?? 'application/octet-stream',
    size: content ? content.length : 0,
    checksum,
  };
}

export async function parseEmail(rawEmail: string): Promise<ParsedEmail> {
  try {
    const parsed = await simpleParser(rawEmail);

    const headers: Record<string, string> = {};
    parsed.headers.forEach((value, key) => {
      headers[key] = Array.isArray(value) ? value.join(', ') : String(value);
    });

    const fromAddr = parsed.from?.value[0];
    const from = fromAddr?.address ?? '';
    const fromName = fromAddr?.name ?? '';

    const receivedRaw = parsed.headers.get('received');
    const receivedChain: string[] = Array.isArray(receivedRaw)
      ? (receivedRaw as string[])
      : receivedRaw
        ? [String(receivedRaw)]
        : [];

    const replyToAddresses = extractAddresses(parsed.replyTo);
    const replyTo = replyToAddresses[0] ?? '';
    const returnPath = headers['return-path'] ?? '';

    const attachments: Attachment[] = (parsed.attachments ?? []).map(processAttachment);

    return {
      from,
      fromName,
      to: extractAddresses(parsed.to),
      cc: extractAddresses(parsed.cc),
      subject: parsed.subject ?? '',
      date: parsed.date ?? new Date(),
      messageId: parsed.messageId ?? '',
      headers,
      textBody: parsed.text ?? '',
      htmlBody: parsed.html || '',
      attachments,
      receivedChain,
      replyTo,
      returnPath,
    };
  } catch (err) {
    logger.error('Email parsing failed', err);
    throw new Error('Failed to parse email');
  }
}
