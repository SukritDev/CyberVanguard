import type {
  DnsTelemetry,
  LexicalAnalysisResult,
  LexicalFinding,
  RdapTelemetry,
  RedirectTelemetry,
  TlsTelemetry,
  Verdict,
} from '../types';

const SUSPICIOUS_TLDS = new Set([
  'zip', 'mov', 'top', 'xyz', 'click', 'tk', 'ml', 'ga', 'cf', 'gq',
  'buzz', 'cam', 'icu', 'support', 'cfd', 'sbs', 'rest', 'loan', 'work',
  'monster', 'quest', 'vip', 'shop', 'online', 'site',
]);

const URL_SHORTENERS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'rb.gy',
  'cutt.ly', 'shorturl.at', 'tiny.cc', 'rebrand.ly',
]);

const PHISHING_KEYWORDS = [
  'login', 'signin', 'verify', 'verification', 'secure', 'security',
  'kyc', 'update', 'suspended', 'suspend', 'unlock', 'confirm', 'otp',
  'upi', 'refund', 'cashback', 'reward', 'prize', 'winner', 'claim',
  'wallet', 'bank', 'banking', 'account', 'password', 'billing', 'invoice',
  'alert', 'urgent', 'blocked', 'expire', 'expired', 'bonus',
];

const BRAND_RULES: Array<{ brand: string; tokens: string[]; officialDomains: string[] }> = [
  { brand: 'SBI', tokens: ['sbi', 'onlinesbi', 'yonosbi'], officialDomains: ['onlinesbi.sbi', 'sbi.co.in'] },
  { brand: 'HDFC Bank', tokens: ['hdfc', 'hdfcbank'], officialDomains: ['hdfcbank.com'] },
  { brand: 'ICICI Bank', tokens: ['icici', 'icicibank'], officialDomains: ['icicibank.com'] },
  { brand: 'Paytm', tokens: ['paytm'], officialDomains: ['paytm.com'] },
  { brand: 'PhonePe', tokens: ['phonepe'], officialDomains: ['phonepe.com'] },
  { brand: 'Google Pay', tokens: ['gpay', 'googlepay'], officialDomains: ['pay.google.com', 'google.com'] },
  { brand: 'NPCI / UPI', tokens: ['npci', 'bhimupi'], officialDomains: ['npci.org.in'] },
  { brand: 'PayPal', tokens: ['paypal'], officialDomains: ['paypal.com'] },
  { brand: 'Microsoft', tokens: ['microsoft', 'office365', 'outlook', 'onedrive'], officialDomains: ['microsoft.com', 'live.com', 'office.com', 'outlook.com'] },
  { brand: 'Google', tokens: ['google', 'gmail', 'gdocs'], officialDomains: ['google.com', 'googleapis.com', 'youtube.com'] },
  { brand: 'Apple', tokens: ['apple', 'icloud'], officialDomains: ['apple.com', 'icloud.com'] },
  { brand: 'Amazon', tokens: ['amazon', 'primevideo'], officialDomains: ['amazon.com', 'amazon.in', 'amzn.to'] },
  { brand: 'WhatsApp', tokens: ['whatsapp'], officialDomains: ['whatsapp.com', 'wa.me'] },
  { brand: 'Instagram', tokens: ['instagram'], officialDomains: ['instagram.com'] },
  { brand: 'Income Tax India', tokens: ['incometax', 'epfo', 'uidai', 'aadhaar'], officialDomains: ['incometax.gov.in', 'epfindia.gov.in', 'uidai.gov.in'] },
];

export function calculateShannonEntropy(value: string): number {
  if (!value) return 0;
  const freq = new Map<string, number>();
  for (const ch of value) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = value.length;
  for (const count of freq.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return Math.round(entropy * 100) / 100;
}

function isOfficialDomain(hostname: string, officialDomains: string[]): boolean {
  const lower = hostname.toLowerCase();
  return officialDomains.some((dom) => lower === dom || lower.endsWith(`.${dom}`));
}

function detectHomoglyph(rawHostname: string): boolean {
  // Detects non-ASCII characters (Cyrillic, Greek, etc.) commonly used in IDN lookalike attacks
  return /[^\x00-\x7F]/.test(rawHostname);
}

export function analyzeUrlLexical(rawUrl: string): LexicalAnalysisResult {
  const normalized = /^https?:\/\//i.test(rawUrl.trim()) ? rawUrl.trim() : `https://${rawUrl.trim()}`;
  const parsed = new URL(normalized);
  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const parts = hostname.split('.').filter(Boolean);
  const tld = parts.length > 1 ? parts[parts.length - 1] : '';
  const subdomainCount = Math.max(0, parts.length - 2);
  const isIpAddress = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(':');
  const isPunycode = hostname.includes('xn--');
  const hasHomoglyph = detectHomoglyph(rawUrl);
  const isHttpOnly = parsed.protocol === 'http:';
  const isShortener = URL_SHORTENERS.has(hostname);
  const hasAtSymbol = parsed.href.includes('@');
  const fullLower = `${hostname}${parsed.pathname}${parsed.search}`.toLowerCase();
  const entropy = calculateShannonEntropy(hostname.replace(/\./g, '') + parsed.pathname.slice(0, 40));

  const findings: LexicalFinding[] = [];
  let riskPoints = 0;

  const push = (finding: LexicalFinding) => {
    findings.push(finding);
    riskPoints += finding.riskPoints;
  };

  if (isIpAddress) {
    push({
      code: 'IP_HOST',
      label: 'Direct IP Address Host',
      detail: 'Uses a numeric IP address instead of a verified brand domain name, a frequent phishing tactic.',
      riskPoints: 30,
      severity: 'high',
      matchedText: hostname,
    });
  }

  if (isPunycode || hasHomoglyph) {
    push({
      code: 'HOMOGLYPH_PUNYCODE',
      label: 'Lookalike / Punycode Domain',
      detail: 'Contains internationalized punycode or non-ASCII lookalike characters that can mimic trusted sites.',
      riskPoints: 32,
      severity: 'high',
      matchedText: hostname,
    });
  }

  if (hasAtSymbol) {
    push({
      code: 'AT_SYMBOL',
      label: 'Misleading @ Redirect Syntax',
      detail: 'The "@" symbol hides the real destination domain that browsers actually navigate to.',
      riskPoints: 28,
      severity: 'high',
      matchedText: '@',
    });
  }

  if (isHttpOnly) {
    push({
      code: 'HTTP_ONLY',
      label: 'Unencrypted HTTP Connection',
      detail: 'Uses plain HTTP instead of HTTPS, leaving passwords and sensitive data exposed in transit.',
      riskPoints: 16,
      severity: 'medium',
      matchedText: 'http://',
    });
  }

  if (SUSPICIOUS_TLDS.has(tld)) {
    push({
      code: 'SUSPICIOUS_TLD',
      label: `High-Abuse Top-Level Domain (.${tld})`,
      detail: `The ".${tld}" domain ending is frequently registered for disposable phishing and scam campaigns.`,
      riskPoints: 16,
      severity: 'medium',
      matchedText: `.${tld}`,
    });
  }

  if (isShortener) {
    push({
      code: 'URL_SHORTENER',
      label: 'Shortened Link Masks Destination',
      detail: 'Uses a link-shortening service that conceals the final website until after redirects complete.',
      riskPoints: 14,
      severity: 'medium',
      matchedText: hostname,
    });
  }

  if (subdomainCount >= 3) {
    push({
      code: 'EXCESSIVE_SUBDOMAINS',
      label: 'Excessive Subdomains',
      detail: `Contains ${subdomainCount} subdomain levels, often used to push a real brand name to the left to fool readers.`,
      riskPoints: 15,
      severity: 'medium',
      matchedText: hostname,
    });
  }

  if (entropy >= 4.15) {
    push({
      code: 'HIGH_ENTROPY',
      label: 'Random / High-Entropy URL Structure',
      detail: `Shannon entropy is ${entropy.toFixed(2)}, suggesting auto-generated or obfuscated phishing path tokens.`,
      riskPoints: 14,
      severity: 'medium',
    });
  }

  const matchedKeywords = PHISHING_KEYWORDS.filter((kw) => {
    const regex = new RegExp(`(^|[^a-z0-9])${kw}([^a-z0-9]|$)`, 'i');
    return regex.test(fullLower) || fullLower.includes(kw);
  });

  // Deduplicate overlapping short keywords when stronger matches exist
  const uniqueKeywords = Array.from(new Set(matchedKeywords)).slice(0, 8);
  if (uniqueKeywords.length >= 2) {
    push({
      code: 'PHISHING_KEYWORDS',
      label: 'Credential & Urgency Keywords',
      detail: `Contains high-pressure or account-sensitive terms: ${uniqueKeywords.join(', ')}.`,
      riskPoints: Math.min(24, uniqueKeywords.length * 6),
      severity: uniqueKeywords.length >= 3 ? 'high' : 'medium',
      matchedText: uniqueKeywords[0],
    });
  } else if (uniqueKeywords.length === 1 && !isOfficialKnownHost(hostname)) {
    push({
      code: 'SENSITIVE_KEYWORD',
      label: 'Account-Sensitive Term in URL',
      detail: `Includes sensitive keyword "${uniqueKeywords[0]}" on a domain worth verifying.`,
      riskPoints: 6,
      severity: 'low',
      matchedText: uniqueKeywords[0],
    });
  }

  let impersonatedBrand: string | null = null;
  const hostCompact = hostname.replace(/[^a-z0-9]/g, '');
  const pathCompact = parsed.pathname.toLowerCase();
  for (const rule of BRAND_RULES) {
    const matchesHostToken = rule.tokens.some((tok) => hostCompact.includes(tok));
    const matchesPathToken = rule.tokens.some((tok) => pathCompact.includes(tok));
    if ((matchesHostToken || matchesPathToken) && !isOfficialDomain(hostname, rule.officialDomains)) {
      if (matchesHostToken) {
        impersonatedBrand = rule.brand;
        push({
          code: 'BRAND_IMPERSONATION',
          label: `Possible ${rule.brand} Impersonation`,
          detail: `Mentions "${rule.brand}" inside the domain name, but is not one of the official domains (${rule.officialDomains.join(', ')}).`,
          riskPoints: 34,
          severity: 'high',
          matchedText: hostname,
        });
        break;
      }
    }
  }

  if (hostname.split('-').length >= 4) {
    push({
      code: 'HYPHENATED_DOMAIN',
      label: 'Heavily Hyphenated Domain',
      detail: 'Uses many hyphens to imitate multi-word official banking or service portals.',
      riskPoints: 14,
      severity: 'medium',
      matchedText: hostname,
    });
  }

  if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
    push({
      code: 'NON_STANDARD_PORT',
      label: `Non-Standard Port (:${parsed.port})`,
      detail: `Connects to custom port ${parsed.port}, which legitimate public portals rarely require.`,
      riskPoints: 14,
      severity: 'medium',
      matchedText: `:${parsed.port}`,
    });
  }

  if (parsed.href.length > 120) {
    push({
      code: 'LONG_URL',
      label: 'Unusually Long URL',
      detail: `URL is ${parsed.href.length} characters long, sometimes used to hide the true host on mobile screens.`,
      riskPoints: 8,
      severity: 'low',
    });
  }

  return {
    hostname,
    entropy,
    subdomainCount,
    tld,
    isIpAddress,
    isPunycode,
    hasHomoglyph,
    isHttpOnly,
    isShortener,
    hasAtSymbol,
    suspiciousKeywords: uniqueKeywords,
    impersonatedBrand,
    riskPoints: Math.min(100, riskPoints),
    findings,
  };
}

function isOfficialKnownHost(hostname: string): boolean {
  return BRAND_RULES.some((r) => isOfficialDomain(hostname, r.officialDomains));
}

export interface HybridScoreInput {
  lexical: LexicalAnalysisResult;
  dns: DnsTelemetry;
  tls: TlsTelemetry;
  redirects: RedirectTelemetry;
  rdap: RdapTelemetry;
  aiScore?: number | null;
  aiFlagged?: boolean;
}

export interface HybridScoreResult {
  riskScore: number;
  verdict: Verdict;
  confidence: number;
  technicalPoints: number;
}

export function computeHybridRiskScore(input: HybridScoreInput): HybridScoreResult {
  let technicalPoints = input.lexical.riskPoints;

  if (!input.dns.resolved) {
    technicalPoints += 22;
  }

  if (input.tls.checked) {
    if (!input.tls.hasTls) {
      technicalPoints += 20;
    } else if (!input.tls.valid) {
      technicalPoints += 24;
    } else if (input.tls.daysUntilExpiry !== null && input.tls.daysUntilExpiry <= 7) {
      technicalPoints += 12;
    }
  }

  if (input.rdap.checked && input.rdap.ageDays !== null) {
    if (input.rdap.ageDays < 7) {
      technicalPoints += 28;
    } else if (input.rdap.ageDays < 30) {
      technicalPoints += 20;
    } else if (input.rdap.ageDays > 365 * 3 && input.lexical.impersonatedBrand === null) {
      technicalPoints = Math.max(0, technicalPoints - 8);
    }
  }

  if (input.redirects.checked) {
    if (input.redirects.crossDomainRedirect) technicalPoints += 14;
    if (input.redirects.hops >= 3) technicalPoints += 12;
  }

  const cappedTechnical = Math.min(100, Math.max(0, Math.round(technicalPoints)));

  let combined = cappedTechnical;
  let confidence = 68;

  if (typeof input.aiScore === 'number' && Number.isFinite(input.aiScore)) {
    const clampedAi = Math.min(100, Math.max(0, Math.round(input.aiScore)));
    // Blend deterministic telemetry with grounded AI analysis, never allowing AI to hide severe technical danger
    combined = Math.round(cappedTechnical * 0.48 + clampedAi * 0.52);
    if (cappedTechnical >= 70) {
      combined = Math.max(combined, cappedTechnical - 5);
    }
    if (input.aiFlagged) {
      combined = Math.max(combined, 72);
    }
    confidence = 86;
  }

  if (input.dns.resolved) confidence += 4;
  if (input.tls.checked && input.tls.hasTls) confidence += 4;
  if (input.rdap.checked && input.rdap.ageDays !== null) confidence += 4;
  confidence = Math.min(98, confidence);

  const riskScore = Math.min(100, Math.max(0, combined));
  const verdict: Verdict =
    riskScore >= 65 ? 'HIGH RISK' : riskScore >= 32 ? 'SUSPICIOUS' : 'SAFE';

  return {
    riskScore,
    verdict,
    confidence,
    technicalPoints: cappedTechnical,
  };
}
