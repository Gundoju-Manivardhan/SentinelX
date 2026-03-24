import { Router, type Request, type Response } from 'express';
import { getDb } from '../db/init.js';
import { parseEmail } from '../services/emailParser.js';
import { validateSPF } from '../services/authentication/spf.js';
import { verifyDKIM } from '../services/authentication/dkim.js';
import { checkDMARC } from '../services/authentication/dmarc.js';
import { analyzeHeaders } from '../services/contentAnalysis/headerAnalysis.js';
import { analyzeBody } from '../services/contentAnalysis/bodyAnalysis.js';
import { analyzeAttachments } from '../services/contentAnalysis/attachmentAnalysis.js';
import { getSenderReputation } from '../services/reputation/senderReputation.js';
import { getDomainReputation } from '../services/reputation/domainReputation.js';
import { classifyEmail } from '../services/ml/bertClassifier.js';
import { detectAnomalies } from '../services/ml/anomalyDetection.js';
import { runEnsemble } from '../services/ml/ensemble.js';
import { analyzeImages } from '../services/analysis/imageAnalysis.js';
import { analyzeLinks } from '../services/analysis/linkAnalysis.js';
import { hashContent } from '../utils/crypto.js';
import { logger } from '../utils/logger.js';
import { createRateLimiter } from '../middleware/rateLimiter.js';

const router = Router();
const limiter = createRateLimiter(30);   // 30 requests per minute per IP
const strictLimiter = createRateLimiter(10); // 10 for the heavy analysis endpoint

router.post('/analyze', strictLimiter, async (req: Request, res: Response): Promise<void> => {
  try {
    const { rawEmail, emailData } = req.body as {
      rawEmail?: string;
      emailData?: Record<string, unknown>;
    };

    if (!rawEmail && !emailData) {
      res.status(400).json({ error: 'rawEmail or emailData is required' });
      return;
    }

    const raw = rawEmail ?? JSON.stringify(emailData ?? {});
    const db = getDb();

    // Parse email
    const parsed = await parseEmail(raw);
    const emailHash = hashContent(raw);
    const fromDomain = parsed.from.split('@')[1] ?? '';

    // Check cache
    const cached = db
      .prepare('SELECT * FROM email_analyses WHERE email_hash = ?')
      .get(emailHash) as { analysis_details: string; overall_risk_score: number; risk_level: string } | undefined;
    if (cached) {
      res.json({ cached: true, analysis: JSON.parse(cached.analysis_details) });
      return;
    }

    // Authentication checks
    const [spfResult, dkimResult] = await Promise.all([
      validateSPF('127.0.0.1', fromDomain, parsed.from),
      verifyDKIM(raw, fromDomain),
    ]);
    const dmarcResult = await checkDMARC(fromDomain, spfResult.result, dkimResult.result);

    // Content analysis
    const headerAnalysis = analyzeHeaders(parsed);
    const bodyAnalysis = analyzeBody(parsed.textBody, parsed.htmlBody, parsed.subject);
    const attachmentAnalysis = analyzeAttachments(parsed.attachments);

    // Reputation
    const senderRep = getSenderReputation(parsed.from, db);
    const domainRep = await getDomainReputation(fromDomain, db);

    // ML classification
    const mlResult = await classifyEmail({
      subject: parsed.subject,
      body: parsed.textBody,
      from: parsed.from,
      headers: JSON.stringify(parsed.headers),
    });

    // Anomaly detection
    const features = {
      wordCount: parsed.textBody.split(/\s+/).length,
      linkCount: bodyAnalysis.linkCount,
      attachmentCount: parsed.attachments.length,
      urgencyScore: bodyAnalysis.urgencyScore,
      subjectLength: parsed.subject.length,
      htmlRatio: parsed.htmlBody.length / Math.max(parsed.textBody.length + parsed.htmlBody.length, 1),
      uniqueDomainCount: bodyAnalysis.suspiciousLinks.length,
    };
    const anomalyResult = detectAnomalies(features, null);

    // Ensemble
    const ensemble = runEnsemble({
      spfResult,
      dkimResult,
      dmarcResult,
      headerScore: headerAnalysis.score,
      bodyScore: bodyAnalysis.score,
      attachmentScore: attachmentAnalysis.score,
      senderRepScore: senderRep.score,
      domainRepScore: domainRep.score,
      mlScore: mlResult.isPhishing ? mlResult.confidence : 0,
      anomalyScore: anomalyResult.anomalyScore,
    });

    // Extended analysis
    const [imageAnalysis, linkAnalysis] = await Promise.all([
      Promise.resolve(analyzeImages(parsed.htmlBody)),
      analyzeLinks(parsed.textBody, parsed.htmlBody),
    ]);

    const analysisDetails = {
      parsed: {
        from: parsed.from,
        fromName: parsed.fromName,
        subject: parsed.subject,
        date: parsed.date,
        to: parsed.to,
        attachmentCount: parsed.attachments.length,
      },
      authentication: { spf: spfResult, dkim: dkimResult, dmarc: dmarcResult },
      content: { headers: headerAnalysis, body: bodyAnalysis, attachments: attachmentAnalysis },
      reputation: { sender: senderRep, domain: domainRep },
      ml: { classification: mlResult, anomaly: anomalyResult },
      ensemble,
      images: imageAnalysis,
      links: linkAnalysis,
    };

    // Persist
    const insertResult = db.prepare(
      `INSERT INTO email_analyses
        (email_hash, from_email, from_domain, subject, raw_headers, raw_body,
         spf_result, dkim_result, dmarc_result, overall_risk_score, risk_level, analysis_details)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      emailHash,
      parsed.from,
      fromDomain,
      parsed.subject,
      JSON.stringify(parsed.headers),
      parsed.textBody.slice(0, 10000),
      spfResult.result,
      dkimResult.result,
      dmarcResult.result,
      ensemble.overallScore,
      ensemble.riskLevel,
      JSON.stringify(analysisDetails),
    );

    res.json({
      id: insertResult.lastInsertRowid,
      cached: false,
      analysis: analysisDetails,
    });
  } catch (err) {
    logger.error('Email analysis error', err);
    res.status(500).json({ error: 'Internal server error during analysis' });
  }
});

router.get('/analysis/:id', limiter, (req: Request, res: Response): void => {
  try {
    const db = getDb();
    const row = db
      .prepare('SELECT * FROM email_analyses WHERE id = ?')
      .get(req.params['id']) as { analysis_details: string; id: number; risk_level: string; overall_risk_score: number } | undefined;
    if (!row) {
      res.status(404).json({ error: 'Analysis not found' });
      return;
    }
    res.json({ ...row, analysis_details: JSON.parse(row.analysis_details) });
  } catch (err) {
    logger.error('Get analysis error', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

router.get('/analyses', limiter, (req: Request, res: Response): void => {
  try {
    const db = getDb();
    const page = Math.max(1, parseInt(String(req.query['page'] ?? '1'), 10));
    const limit = Math.min(50, Math.max(1, parseInt(String(req.query['limit'] ?? '20'), 10)));
    const offset = (page - 1) * limit;

    const rows = db
      .prepare(
        `SELECT id, from_email, from_domain, subject, spf_result, dkim_result, dmarc_result,
                overall_risk_score, risk_level, created_at
         FROM email_analyses ORDER BY created_at DESC LIMIT ? OFFSET ?`,
      )
      .all(limit, offset) as unknown[];

    const total = (db.prepare('SELECT COUNT(*) as c FROM email_analyses').get() as { c: number }).c;
    res.json({ analyses: rows, total, page, limit });
  } catch (err) {
    logger.error('List analyses error', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

export default router;
