import 'dotenv/config';
import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer as createViteServer } from 'vite';
import {
  extractUrlsFromText,
  validateAndNormalizeUrl,
} from './src/lib/security.ts';
import { computeHybridRiskScore } from './src/lib/heuristics.ts';
import { analyzeMessageLocally, computeMessageForensics } from './src/lib/messageHeuristics.ts';
import { runTechnicalInspection } from './server/inspector.ts';
import {
  analyzeImageWithGemini,
  analyzeMessageWithGemini,
  analyzeUrlWithGemini,
  buildRedFlagsFromSources,
  fetchLiveWebThreatAlerts,
  generateAwarenessChallenge,
  translateReportContent,
} from './server/gemini.ts';
import {
  findLanguageByCode,
  isRtlLanguage,
  normalizeLanguageKey,
  sanitizeCustomLanguageName,
} from './src/constants/languages.ts';
import type {
  AwarenessCategory,
  ScanReport,
  ThreatFeedItem,
  ThreatFeedResponse,
} from './src/types.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;
const app = express();

app.disable('x-powered-by');
app.use(express.json({ limit: '8mb' }));

// Basic security headers for API responses
app.use('/api', (_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', 'no-store');
  next();
});

const ALLOWED_IMAGE_MIME = new Set(['image/png', 'image/jpeg', 'image/webp', 'image/gif']);
const ALLOWED_AWARENESS_CATS = new Set<AwarenessCategory>(['phishing', 'upi', 'job', 'qr']);

let threatFeedCache: { data: ThreatFeedResponse; expiresAt: number } | null = null;

function makeReportId(): string {
  return `scan-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
}

function handleApiError(res: express.Response, err: unknown, fallbackMessage: string) {
  const raw = err instanceof Error ? err.message : String(err);
  console.error('[CyberVanguard API Error]:', raw);
  if (err instanceof Error && err.stack) {
    console.error(err.stack);
  }

  if (/API_KEY_INVALID|401|403|PERMISSION_DENIED/i.test(raw)) {
    return res.status(502).json({
      error: 'The AI analysis service could not authenticate. Please verify the API key in Settings > Secrets.',
    });
  }
  if (/RESOURCE_EXHAUSTED|429/i.test(raw)) {
    return res.status(429).json({
      error: 'Analysis rate limit reached. Please wait a moment and try again.',
    });
  }
  return res.status(500).json({ error: fallbackMessage });
}

app.get('/api/health', (_req, res) => {
  res.json({
    ok: true,
    service: 'CyberVanguard',
    serverTime: new Date().toISOString(),
  });
});

app.post('/api/scan/url', async (req, res) => {
  try {
    const rawUrl = typeof req.body?.url === 'string' ? req.body.url : '';
    const validation = validateAndNormalizeUrl(rawUrl);
    if (!validation.valid || !validation.normalized) {
      return res.status(400).json({ error: validation.error ?? 'Invalid URL.' });
    }

    const telemetry = await runTechnicalInspection(validation.normalized);

    let aiResult: Awaited<ReturnType<typeof analyzeUrlWithGemini>> | null = null;
    let aiNote: string | null = null;

    if (process.env.GEMINI_API_KEY) {
      try {
        aiResult = await analyzeUrlWithGemini(validation.normalized, telemetry);
        aiNote = aiResult.aiNote;
      } catch (err) {
        console.error('[CyberVanguard URL AI Fallback]:', err instanceof Error ? err.stack || err.message : err);
        aiNote = 'Live AI analysis unavailable; risk score reflects live DNS, TLS, RDAP, redirect, and lexical telemetry.';
      }
    } else {
      aiNote = 'Live network inspection completed; AI web grounding is currently unconfigured.';
    }

    const scored = computeHybridRiskScore({
      lexical: telemetry.lexical,
      dns: telemetry.dns,
      tls: telemetry.tls,
      redirects: telemetry.redirects,
      rdap: telemetry.rdap,
      aiScore: aiResult?.assessment.riskScore ?? null,
      aiFlagged: aiResult?.assessment.flagged ?? false,
    });

    telemetry.threatIntelMatch = aiResult
      ? aiResult.assessment.flagged || scored.riskScore >= 65
        ? 'flagged'
        : 'clear'
      : 'unknown';

    const fallbackSummary =
      scored.verdict === 'HIGH RISK'
        ? `Live technical checks detected serious risk indicators for ${telemetry.lexical.hostname}.`
        : scored.verdict === 'SUSPICIOUS'
        ? `Several technical signals on ${telemetry.lexical.hostname} require extra caution before opening or sharing information.`
        : `${telemetry.lexical.hostname} passed live DNS, TLS, and structural checks with no major warning signs.`;

    const fallbackReasons = telemetry.lexical.findings.length > 0
      ? telemetry.lexical.findings.map((f) => f.detail)
      : [
          telemetry.dns.resolved
            ? `Domain resolves to active IP address${telemetry.dns.addresses[0] ? ` (${telemetry.dns.addresses[0]})` : ''}.`
            : 'Domain did not resolve to any active IP address.',
          telemetry.tls.valid
            ? `Valid TLS certificate issued by ${telemetry.tls.issuer ?? 'a trusted authority'}.`
            : 'Connection lacks a valid, trusted TLS/SSL certificate.',
          telemetry.rdap.ageDays !== null
            ? `Domain registration age is ${telemetry.rdap.ageDays} days.`
            : 'Domain registration age could not be confirmed from RDAP.',
        ];

    const fallbackActions =
      scored.verdict === 'HIGH RISK'
        ? [
            'Close the link immediately and do not enter passwords, OTPs, or UPI PINs.',
            'Verify the brand website by typing its official address manually in a new tab.',
            'If money or account data was shared, report at cybercrime.gov.in or call 1930 immediately.',
          ]
        : scored.verdict === 'SUSPICIOUS'
        ? [
            'Confirm who sent this link through a separate official phone number or app.',
            'Avoid submitting personal, banking, or login information on this page.',
            'Check the spelling of the main domain carefully before trusting the site.',
          ]
        : [
            'Still verify that you are on the exact page you intended before signing in.',
            'Keep two-factor authentication enabled on important email and banking accounts.',
          ];

    const report: ScanReport = {
      id: makeReportId(),
      channel: 'url',
      inputPreview: validation.normalized,
      analyzedText: validation.normalized,
      extractedUrl: validation.normalized,
      riskScore: scored.riskScore,
      verdict: scored.verdict,
      confidence: scored.confidence,
      threatCategory: aiResult?.assessment.threatCategory ?? (telemetry.lexical.impersonatedBrand ? 'phishing' : 'general'),
      summary: aiResult?.assessment.summary || fallbackSummary,
      plainLanguageReasons: aiResult?.assessment.plainLanguageReasons?.length
        ? aiResult.assessment.plainLanguageReasons
        : fallbackReasons,
      highlightedSegments: aiResult?.assessment.highlightedSegments ?? telemetry.lexical.findings
        .filter((f) => f.matchedText)
        .map((f) => ({
          text: f.matchedText as string,
          reason: f.detail,
          severity: f.severity,
          category: f.label,
        })),
      redFlags: buildRedFlagsFromSources(aiResult?.assessment.redFlags ?? [], telemetry),
      actionChecklist: aiResult?.assessment.actionChecklist?.length
        ? aiResult.assessment.actionChecklist
        : fallbackActions,
      citations: aiResult?.citations ?? [],
      usedGrounding: aiResult?.usedGrounding ?? false,
      telemetry,
      aiNote,
      scannedAt: new Date().toISOString(),
    };

    return res.json(report);
  } catch (err) {
    return handleApiError(res, err, 'Could not complete the URL threat scan.');
  }
});

app.post('/api/scan/message', async (req, res) => {
  try {
    const rawText = typeof req.body?.text === 'string' ? req.body.text.trim() : '';
    if (rawText.length < 5) {
      return res.status(400).json({ error: 'Please paste at least a short message or email to inspect.' });
    }
    if (rawText.length > 6000) {
      return res.status(400).json({ error: 'Message text is too long (maximum 6,000 characters).' });
    }

    const embeddedUrls = extractUrlsFromText(rawText);
    const primaryUrl = embeddedUrls[0] ?? null;
    const telemetry = primaryUrl ? await runTechnicalInspection(primaryUrl).catch(() => null) : null;

    let assessment;
    let citations = [] as ScanReport['citations'];
    let usedGrounding = false;
    let aiNote: string | null = null;
    let confidence = telemetry ? 92 : 85;

    if (process.env.GEMINI_API_KEY) {
      try {
        const aiRes = await analyzeMessageWithGemini(rawText, telemetry);
        assessment = aiRes.assessment;
        citations = aiRes.citations;
        usedGrounding = aiRes.usedGrounding;
        aiNote = aiRes.aiNote;
      } catch (err) {
        console.error('[CyberVanguard Message Step C Fallback]:', err instanceof Error ? err.stack || err.message : err);
        const hasRiskyUrl = Boolean(
          telemetry && (telemetry.lexical.riskPoints >= 25 || !telemetry.tls.valid || telemetry.rdap.isNewDomain)
        );
        assessment = analyzeMessageLocally(rawText, hasRiskyUrl);
        aiNote = 'AI service temporarily unreachable; analyzed via local heuristic & OTP/scam pattern engine.';
        confidence = 78;
      }
    } else {
      const hasRiskyUrl = Boolean(
        telemetry && (telemetry.lexical.riskPoints >= 25 || !telemetry.tls.valid || telemetry.rdap.isNewDomain)
      );
      assessment = analyzeMessageLocally(rawText, hasRiskyUrl);
      aiNote = 'Analyzed via local heuristic & OTP/scam pattern engine.';
      confidence = 78;
    }

    let riskScore = Math.min(100, Math.max(0, Math.round(assessment.riskScore)));

    if (telemetry) {
      const tech = computeHybridRiskScore({
        lexical: telemetry.lexical,
        dns: telemetry.dns,
        tls: telemetry.tls,
        redirects: telemetry.redirects,
        rdap: telemetry.rdap,
        aiScore: riskScore,
        aiFlagged: assessment.flagged,
      });
      riskScore = tech.riskScore;
      telemetry.threatIntelMatch = assessment.flagged || riskScore >= 65 ? 'flagged' : 'clear';
    }

    const verdict = riskScore >= 65 ? 'HIGH RISK' : riskScore >= 32 ? 'SUSPICIOUS' : 'SAFE';
    const messageForensics = computeMessageForensics(rawText);

    const report: ScanReport = {
      id: makeReportId(),
      channel: 'message',
      inputPreview: rawText.slice(0, 140),
      analyzedText: rawText,
      extractedUrl: primaryUrl,
      riskScore,
      verdict,
      confidence,
      threatCategory: assessment.threatCategory ?? 'phishing',
      summary: assessment.summary,
      plainLanguageReasons: assessment.plainLanguageReasons ?? [],
      highlightedSegments: assessment.highlightedSegments ?? [],
      redFlags: buildRedFlagsFromSources(assessment.redFlags ?? [], telemetry),
      actionChecklist: assessment.actionChecklist ?? [],
      citations,
      usedGrounding,
      telemetry,
      messageForensics,
      aiNote,
      scannedAt: new Date().toISOString(),
    };

    return res.json(report);
  } catch (err) {
    return handleApiError(res, err, 'Could not analyze the submitted message.');
  }
});

app.post('/api/scan/image', async (req, res) => {
  try {
    const rawBase64 = typeof req.body?.imageBase64 === 'string' ? req.body.imageBase64 : '';
    const mimeType = typeof req.body?.mimeType === 'string' ? req.body.mimeType.toLowerCase() : '';
    const qrPayload =
      typeof req.body?.qrPayload === 'string' && req.body.qrPayload.trim()
        ? req.body.qrPayload.trim().slice(0, 2000)
        : null;

    if (!rawBase64 || !ALLOWED_IMAGE_MIME.has(mimeType)) {
      return res.status(400).json({
        error: 'Please upload a valid PNG, JPEG, WebP, or GIF image.',
      });
    }

    // Reject oversized base64 images (~6MB decoded cap)
    if (rawBase64.length > 8 * 1024 * 1024) {
      return res.status(400).json({ error: 'Image is too large. Please upload an image under 6 MB.' });
    }

    const base64Data = rawBase64.includes(',') ? rawBase64.split(',')[1] : rawBase64;
    if (!/^[A-Za-z0-9+/=\s]+$/.test(base64Data.slice(0, 128))) {
      return res.status(400).json({ error: 'Image encoding is invalid.' });
    }

    let assessment;
    let citations = [] as ScanReport['citations'];
    let usedGrounding = false;
    let aiNote: string | null = null;

    if (process.env.GEMINI_API_KEY) {
      try {
        const aiRes = await analyzeImageWithGemini({
          base64Data,
          mimeType,
          qrPayload,
        });
        assessment = aiRes.assessment;
        citations = aiRes.citations;
        usedGrounding = aiRes.usedGrounding;
        aiNote = aiRes.aiNote;
      } catch (err) {
        console.error('[CyberVanguard Image Step C Fallback]:', err instanceof Error ? err.stack || err.message : err);
        const fallbackText = qrPayload || 'Uploaded QR / Screenshot image';
        const local = analyzeMessageLocally(fallbackText, false);
        assessment = { ...local, extractedContent: fallbackText, extractedUrl: '' };
        aiNote = 'AI vision temporarily unreachable; analyzed decoded QR payload using local pattern engine.';
      }
    } else {
      const fallbackText = qrPayload || 'Uploaded QR / Screenshot image';
      const local = analyzeMessageLocally(fallbackText, false);
      assessment = { ...local, extractedContent: fallbackText, extractedUrl: '' };
      aiNote = 'Analyzed decoded QR payload using local pattern engine.';
    }

    const combinedText = [
      qrPayload ? `Decoded QR Payload: ${qrPayload}` : '',
      assessment.extractedContent || '',
    ]
      .filter(Boolean)
      .join('\n');

    const urlCandidates = [
      ...(qrPayload && validateAndNormalizeUrl(qrPayload).valid ? [qrPayload] : []),
      ...(qrPayload ? extractUrlsFromText(qrPayload) : []),
      ...(assessment.extractedUrl && validateAndNormalizeUrl(assessment.extractedUrl).valid
        ? [assessment.extractedUrl]
        : []),
      ...extractUrlsFromText(combinedText),
    ];
    const primaryUrl = urlCandidates[0] ?? null;
    const validPrimary = primaryUrl ? validateAndNormalizeUrl(primaryUrl).normalized ?? null : null;

    const telemetry = validPrimary
      ? await runTechnicalInspection(validPrimary).catch(() => null)
      : null;

    let riskScore = Math.min(100, Math.max(0, Math.round(assessment.riskScore)));
    if (telemetry) {
      const hybrid = computeHybridRiskScore({
        lexical: telemetry.lexical,
        dns: telemetry.dns,
        tls: telemetry.tls,
        redirects: telemetry.redirects,
        rdap: telemetry.rdap,
        aiScore: riskScore,
        aiFlagged: assessment.flagged,
      });
      riskScore = hybrid.riskScore;
      telemetry.threatIntelMatch = assessment.flagged || riskScore >= 65 ? 'flagged' : 'clear';
    }

    const verdict = riskScore >= 65 ? 'HIGH RISK' : riskScore >= 32 ? 'SUSPICIOUS' : 'SAFE';
    const messageForensics = telemetry ? null : computeMessageForensics(combinedText || 'Image analyzed by vision forensics.');

    const report: ScanReport = {
      id: makeReportId(),
      channel: 'image',
      inputPreview: (qrPayload || assessment.extractedContent || 'Uploaded QR / Screenshot').slice(0, 140),
      analyzedText: combinedText || 'Image analyzed by vision forensics.',
      extractedUrl: validPrimary,
      qrDecoded: Boolean(qrPayload),
      qrPayloadText: qrPayload,
      riskScore,
      verdict,
      confidence: telemetry ? 93 : 82,
      threatCategory: qrPayload ? 'qr' : assessment.threatCategory ?? 'general',
      summary: assessment.summary,
      plainLanguageReasons: assessment.plainLanguageReasons ?? [],
      highlightedSegments: assessment.highlightedSegments ?? [],
      redFlags: buildRedFlagsFromSources(assessment.redFlags ?? [], telemetry),
      actionChecklist: assessment.actionChecklist ?? [],
      citations,
      usedGrounding,
      telemetry,
      messageForensics,
      aiNote,
      scannedAt: new Date().toISOString(),
    };

    return res.json(report);
  } catch (err) {
    return handleApiError(res, err, 'Could not analyze the uploaded image.');
  }
});

app.post('/api/translate', async (req, res) => {
  try {
    const scanId = typeof req.body?.scanId === 'string' ? req.body.scanId.slice(0, 80) : '';
    const rawCode = String(
      req.body?.targetLanguageCode ?? req.body?.language ?? ''
    ).trim();
    const isCustom =
      Boolean(req.body?.isCustom) || rawCode.toLowerCase().startsWith('custom:');

    const known = !isCustom ? findLanguageByCode(rawCode) : undefined;
    if (!isCustom && !known) {
      return res.status(400).json({ error: 'Unsupported target language code.' });
    }

    const sanitizedName = known
      ? known.name
      : sanitizeCustomLanguageName(
          typeof req.body?.targetLanguageName === 'string'
            ? req.body.targetLanguageName
            : rawCode.replace(/^custom:/i, '')
        );

    if (!sanitizedName || sanitizedName.length < 2) {
      return res.status(400).json({
        error: 'Please enter a valid language name (2–40 characters).',
      });
    }

    const normalizedKey = isCustom
      ? normalizeLanguageKey(sanitizedName, true)
      : known!.code;
    const dir = isRtlLanguage(normalizedKey, sanitizedName) ? 'rtl' : 'ltr';

    const source =
      req.body?.payload && typeof req.body.payload === 'object'
        ? req.body.payload
        : req.body;

    const verdict =
      typeof source?.verdict === 'string' ? source.verdict.slice(0, 24) : undefined;
    const summary = typeof source?.summary === 'string' ? source.summary : '';
    const plainLanguageReasons = Array.isArray(source?.plainLanguageReasons)
      ? source.plainLanguageReasons.filter((x: unknown): x is string => typeof x === 'string')
      : [];
    const actionChecklist = Array.isArray(source?.actionChecklist)
      ? source.actionChecklist.filter((x: unknown): x is string => typeof x === 'string')
      : [];
    const redFlags = Array.isArray(source?.redFlags)
      ? source.redFlags
          .filter(
            (x: unknown): x is { id: string; title: string; detail: string } =>
              Boolean(x) &&
              typeof (x as { id?: unknown }).id === 'string' &&
              typeof (x as { title?: unknown }).title === 'string' &&
              typeof (x as { detail?: unknown }).detail === 'string'
          )
          .slice(0, 8)
      : [];
    const highlightedSegments = Array.isArray(source?.highlightedSegments)
      ? source.highlightedSegments
          .filter(
            (x: unknown): x is { category: string; reason: string } =>
              Boolean(x) &&
              typeof (x as { category?: unknown }).category === 'string' &&
              typeof (x as { reason?: unknown }).reason === 'string'
          )
          .slice(0, 8)
      : [];

    if (!summary) {
      return res.status(400).json({ error: 'Missing report content to translate.' });
    }

    const translated = await translateReportContent(
      {
        verdict,
        summary,
        plainLanguageReasons,
        actionChecklist,
        redFlags,
        highlightedSegments,
      },
      {
        code: normalizedKey,
        name: sanitizedName,
        isCustom,
      }
    );

    return res.json({
      scanId: scanId || undefined,
      language: normalizedKey,
      languageName: sanitizedName,
      dir,
      ...translated,
      translatedAt: new Date().toISOString(),
    });
  } catch (err) {
    const raw = err instanceof Error ? err.message : String(err);
    console.error('[CyberVanguard Translate Error]:', raw);
    if (/429|quota|rate limit/i.test(raw)) {
      return res.status(429).json({
        error: 'Translation temporarily unavailable due to rate limit. Please try again.',
      });
    }
    return res.status(502).json({
      error: 'Translation temporarily unavailable. Please try again.',
    });
  }
});

async function fetchCisaKevFeed(): Promise<ThreatFeedItem[]> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const resp = await fetch(
      'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json',
      {
        signal: controller.signal,
        headers: { 'User-Agent': 'CyberVanguard-ThreatFeed/1.0' },
      }
    );
    if (!resp.ok) {
      throw new Error(`CISA feed returned HTTP ${resp.status}`);
    }
    const data = (await resp.json()) as {
      vulnerabilities?: Array<{
        cveID: string;
        vendorProject: string;
        product: string;
        vulnerabilityName: string;
        dateAdded: string;
        shortDescription: string;
        requiredAction: string;
        knownRansomwareCampaignUse?: string;
      }>;
    };
    const sorted = (data.vulnerabilities ?? [])
      .slice()
      .sort((a, b) => (b.dateAdded ?? '').localeCompare(a.dateAdded ?? ''))
      .slice(0, 6);

    return sorted.map((v) => ({
      id: `cisa-${v.cveID}`,
      title: `${v.vendorProject} ${v.product}: ${v.vulnerabilityName}`,
      summary: v.shortDescription,
      source: 'CISA KEV',
      category: 'malware',
      severity: v.knownRansomwareCampaignUse === 'Known' ? 'critical' : 'high',
      date: v.dateAdded,
      region: 'Global',
      action: v.requiredAction,
      cveId: v.cveID,
      vendor: v.vendorProject,
      ransomwareKnown: v.knownRansomwareCampaignUse === 'Known',
      referenceUrl: `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(v.cveID)}`,
    }));
  } finally {
    clearTimeout(timer);
  }
}

app.get('/api/threat-feed', async (req, res) => {
  const forceRefresh = req.query.refresh === '1';
  if (!forceRefresh && threatFeedCache && threatFeedCache.expiresAt > Date.now()) {
    return res.json(threatFeedCache.data);
  }

  const [cisaSettled, webSettled] = await Promise.allSettled([
    fetchCisaKevFeed(),
    process.env.GEMINI_API_KEY
      ? fetchLiveWebThreatAlerts(forceRefresh)
      : Promise.reject(new Error('Search grounding key not configured.')),
  ]);

  const cisaItems = cisaSettled.status === 'fulfilled' ? cisaSettled.value : [];
  const webItems = webSettled.status === 'fulfilled' ? webSettled.value.items : [];
  const webCitations = webSettled.status === 'fulfilled' ? webSettled.value.citations : [];

  // Interleave live web scam alerts & CISA KEV advisories so both stand out
  const combined: ThreatFeedItem[] = [];
  const maxLen = Math.max(webItems.length, cisaItems.length);
  for (let i = 0; i < maxLen; i++) {
    if (webItems[i]) combined.push(webItems[i]);
    if (cisaItems[i]) combined.push(cisaItems[i]);
  }

  const payload: ThreatFeedResponse = {
    fetchedAt: new Date().toISOString(),
    items: combined,
    sourcesStatus: {
      cisa: {
        ok: cisaSettled.status === 'fulfilled',
        count: cisaItems.length,
        error:
          cisaSettled.status === 'rejected'
            ? cisaSettled.reason instanceof Error
              ? cisaSettled.reason.message
              : 'CISA feed timed out'
            : undefined,
      },
      geminiSearch: {
        ok: webSettled.status === 'fulfilled',
        count: webItems.length,
        error:
          webSettled.status === 'rejected'
            ? webSettled.reason instanceof Error
              ? webSettled.reason.message
              : 'Live search feed timed out'
            : undefined,
      },
    },
    citations: webCitations,
  };

  if (combined.length > 0) {
    threatFeedCache = {
      data: payload,
      expiresAt: Date.now() + 5 * 60 * 1000,
    };
  }

  return res.json(payload);
});

app.post('/api/awareness/challenge', async (req, res) => {
  try {
    const rawCat = req.body?.category as AwarenessCategory;
    const category: AwarenessCategory = ALLOWED_AWARENESS_CATS.has(rawCat) ? rawCat : 'phishing';
    const context =
      typeof req.body?.context === 'string' && req.body.context.trim()
        ? req.body.context.trim().slice(0, 600)
        : undefined;

    const challenge = await generateAwarenessChallenge({ category, context });
    return res.json(challenge);
  } catch (err) {
    return handleApiError(res, err, 'Could not generate a new interactive challenge.');
  }
});

async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    const disableHmr = process.env.DISABLE_HMR === 'true';
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        hmr: disableHmr ? false : undefined,
        watch: disableHmr ? null : undefined,
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`CyberVanguard server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start CyberVanguard server:', err);
  process.exit(1);
});
