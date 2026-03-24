import { GoogleGenAI } from '@google/genai';
import { hashContent } from '../../utils/crypto.js';
import { logger } from '../../utils/logger.js';

export interface EmailContent {
  subject: string;
  body: string;
  from: string;
  headers: string;
}

export interface ClassificationResult {
  isPhishing: boolean;
  confidence: number;
  reasoning: string;
  phishingType: string | null;
  indicators: string[];
}

const resultCache = new Map<string, ClassificationResult>();

const SYSTEM_PROMPT = `You are a cybersecurity expert specialising in email phishing detection.
Analyse the provided email and determine if it is a phishing attempt or a legitimate email.
Respond with a JSON object containing:
- isPhishing: boolean
- confidence: number between 0 and 1
- reasoning: string explaining your decision
- phishingType: string or null (e.g. "credential harvesting", "malware delivery", "business email compromise", "advance fee fraud")
- indicators: array of strings listing specific phishing indicators found

Be precise and conservative – only flag as phishing when there is strong evidence.`;

export async function classifyEmail(emailContent: EmailContent): Promise<ClassificationResult> {
  const contentHash = hashContent(
    `${emailContent.subject}|${emailContent.from}|${emailContent.body.slice(0, 2000)}`,
  );

  const cached = resultCache.get(contentHash);
  if (cached) {
    logger.debug('ML classification cache hit');
    return cached;
  }

  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey) {
    logger.warn('GEMINI_API_KEY not set – returning neutral classification');
    return {
      isPhishing: false,
      confidence: 0.5,
      reasoning: 'ML classification unavailable (no API key)',
      phishingType: null,
      indicators: [],
    };
  }

  try {
    const genai = new GoogleGenAI({ apiKey });

    const prompt = `${SYSTEM_PROMPT}

Email to analyse:
FROM: ${emailContent.from}
SUBJECT: ${emailContent.subject}
HEADERS: ${emailContent.headers.slice(0, 500)}
BODY:
${emailContent.body.slice(0, 3000)}

Respond with valid JSON only.`;

    const response = await genai.models.generateContent({
      model: 'gemini-2.0-flash',
      contents: prompt,
    });

    const text = response.text ?? '';
    const jsonMatch = /\{[\s\S]*\}/.exec(text);
    if (!jsonMatch) throw new Error('No JSON in Gemini response');

    const parsed = JSON.parse(jsonMatch[0]) as ClassificationResult;
    resultCache.set(contentHash, parsed);
    return parsed;
  } catch (err) {
    logger.error('Gemini classification error', err);
    return {
      isPhishing: false,
      confidence: 0.5,
      reasoning: 'Classification error – treating as unknown',
      phishingType: null,
      indicators: [],
    };
  }
}
