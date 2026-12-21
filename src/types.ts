export type ScanChannel = 'url' | 'message' | 'image';

export type Verdict = 'SAFE' | 'SUSPICIOUS' | 'HIGH RISK';

export type Severity = 'low' | 'medium' | 'high' | 'critical';

export type PrimaryLanguageCode = 'en' | 'hi' | 'bn';

export type LanguageCode = string;

export type ThreatCategory = 'phishing' | 'upi' | 'job' | 'qr' | 'malware' | 'general';

export interface CitationSource {
  url: string;
  title: string;
}

export interface HighlightedSegment {
  text: string;
  reason: string;
  severity: 'low' | 'medium' | 'high';
  category: string;
}

export interface RedFlagItem {
  id: string;
  title: string;
  detail: string;
  severity: 'low' | 'medium' | 'high';
  source: 'lexical' | 'network' | 'intel' | 'content';
}

export interface DnsTelemetry {
  resolved: boolean;
  addresses: string[];
  ipv6Addresses: string[];
  latencyMs: number;
  error?: string;
}

export interface TlsTelemetry {
  checked: boolean;
  hasTls: boolean;
  valid: boolean;
  issuer: string | null;
  subject: string | null;
  validFrom: string | null;
  validTo: string | null;
  daysUntilExpiry: number | null;
  authorizationError: string | null;
  protocol: string | null;
  error?: string;
}

export interface RedirectHop {
  url: string;
  statusCode: number | null;
  location: string | null;
}

export interface RedirectTelemetry {
  checked: boolean;
  finalUrl: string;
  finalHost: string;
  lastStatusCode: number | null;
  hops: number;
  chain: RedirectHop[];
  crossDomainRedirect: boolean;
  error?: string;
}

export interface RdapTelemetry {
  checked: boolean;
  registrableDomain: string;
  registeredAt: string | null;
  ageDays: number | null;
  ageLabel: string | null;
  isNewDomain: boolean;
  registrar: string | null;
  source?: string | null;
  error?: string;
}

export interface MessageForensics {
  manipulationCount: number;
  manipulationCues: string[];
  scamVector: string;
  wordCount: number;
  entityCount: number;
  hasOffPlatformHandle: boolean;
}

export interface LexicalFinding {
  code: string;
  label: string;
  detail: string;
  riskPoints: number;
  severity: 'low' | 'medium' | 'high';
  matchedText?: string;
}

export interface LexicalAnalysisResult {
  hostname: string;
  entropy: number;
  subdomainCount: number;
  tld: string;
  isIpAddress: boolean;
  isPunycode: boolean;
  hasHomoglyph: boolean;
  isHttpOnly: boolean;
  isShortener: boolean;
  hasAtSymbol: boolean;
  suspiciousKeywords: string[];
  impersonatedBrand: string | null;
  riskPoints: number;
  findings: LexicalFinding[];
}

export interface TechnicalTelemetry {
  url: string;
  dns: DnsTelemetry;
  tls: TlsTelemetry;
  redirects: RedirectTelemetry;
  rdap: RdapTelemetry;
  lexical: LexicalAnalysisResult;
  threatIntelMatch: 'clear' | 'flagged' | 'unknown';
  inspectedAt: string;
}

export interface TranslatedContent {
  language: LanguageCode;
  languageName?: string;
  dir?: 'ltr' | 'rtl';
  verdictLabel?: string;
  summary: string;
  plainLanguageReasons: string[];
  actionChecklist: string[];
  redFlags?: Array<{ id: string; title: string; detail: string }>;
  highlightedSegments?: Array<{ category: string; reason: string }>;
  translatedAt: string;
}

export interface ScanReport {
  id: string;
  channel: ScanChannel;
  inputPreview: string;
  analyzedText: string;
  extractedUrl?: string | null;
  qrDecoded?: boolean;
  qrPayloadText?: string | null;
  usedGrounding?: boolean;
  riskScore: number;
  verdict: Verdict;
  confidence: number;
  threatCategory: ThreatCategory;
  summary: string;
  plainLanguageReasons: string[];
  highlightedSegments: HighlightedSegment[];
  redFlags: RedFlagItem[];
  actionChecklist: string[];
  citations: CitationSource[];
  telemetry?: TechnicalTelemetry | null;
  messageForensics?: MessageForensics | null;
  aiNote?: string | null;
  scannedAt: string;
  scannedAtLocal?: string;
  translations?: Partial<Record<LanguageCode, TranslatedContent>>;
}

export interface ThreatFeedItem {
  id: string;
  title: string;
  summary: string;
  source: 'CISA KEV' | 'Live Web Intel';
  category: ThreatCategory;
  severity: Severity;
  date: string;
  region: 'Global' | 'India';
  action: string;
  cveId?: string;
  vendor?: string;
  ransomwareKnown?: boolean;
  referenceUrl?: string;
}

export interface ThreatFeedResponse {
  fetchedAt: string;
  items: ThreatFeedItem[];
  sourcesStatus: {
    cisa: { ok: boolean; count: number; error?: string };
    geminiSearch: { ok: boolean; count: number; error?: string };
  };
  citations: CitationSource[];
}

export type AwarenessCategory = 'phishing' | 'upi' | 'job' | 'qr';

export interface ChallengeRedFlagOption {
  id: string;
  label: string;
  clueSnippet: string;
}

export interface AwarenessChallenge {
  id: string;
  category: AwarenessCategory;
  difficulty: 'Beginner' | 'Intermediate' | 'Advanced';
  channelLabel: string;
  senderName: string;
  senderHandle: string;
  subject?: string;
  body: string;
  timestampLabel: string;
  isScam: boolean;
  redFlagOptions: ChallengeRedFlagOption[];
  correctRedFlagId: string;
  explanation: string;
  safetyTip: string;
  adaptedFromContext?: string;
  generatedAt: string;
}

export interface HygieneBadge {
  id: string;
  title: string;
  description: string;
  unlockedAt?: string;
}

export interface CategoryStat {
  attempted: number;
  correct: number;
}

export interface HygieneProfile {
  score: number;
  streak: number;
  bestStreak: number;
  completedChallenges: number;
  correctAnswers: number;
  categories: Record<AwarenessCategory, CategoryStat>;
  badges: HygieneBadge[];
  lastUpdated: string;
}
