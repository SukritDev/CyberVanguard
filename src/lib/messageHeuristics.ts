import type {
  HighlightedSegment,
  MessageForensics,
  ThreatCategory,
  Verdict,
} from '../types';

export interface LocalMessageAssessment {
  riskScore: number;
  verdict: Verdict;
  flagged: boolean;
  threatCategory: ThreatCategory;
  summary: string;
  plainLanguageReasons: string[];
  highlightedSegments: HighlightedSegment[];
  redFlags: Array<{
    title: string;
    detail: string;
    severity: 'low' | 'medium' | 'high';
  }>;
  actionChecklist: string[];
}

interface PatternRule {
  regex: RegExp;
  category: string;
  threatCategory: ThreatCategory;
  title: string;
  reason: string;
  severity: 'low' | 'medium' | 'high';
  points: number;
}

const SCAM_RULES: PatternRule[] = [
  {
    regex: /\b(account\s+will\s+be\s+blocked|account\s+blocked|suspended|deactivated|frozen\s+today|permanently\s+closed)\b/i,
    category: 'Account Threat',
    threatCategory: 'upi',
    title: 'Account Suspension Threat',
    reason: 'Threatens immediate account closure or blocking to create panic and stop you from verifying calmly.',
    severity: 'high',
    points: 28,
  },
  {
    regex: /\b(urgent|immediately|act\s+now|within\s+\d+\s*(?:hours?|mins?|minutes?)|last\s+warning|expires?\s+today|final\s+notice)\b/i,
    category: 'Urgency Trigger',
    threatCategory: 'phishing',
    title: 'High-Pressure Urgency',
    reason: 'Uses urgent deadlines to rush you into clicking a link or revealing sensitive details.',
    severity: 'medium',
    points: 18,
  },
  {
    regex: /\b(kyc\s+(?:update|pending|incomplete|expired|verify)|update\s+(?:your\s+)?(?:pan|aadhaar|kyc))\b/i,
    category: 'KYC Lure',
    threatCategory: 'upi',
    title: 'Suspicious KYC Update Request',
    reason: 'Banks never require urgent KYC updates through random SMS links or personal phone numbers.',
    severity: 'high',
    points: 26,
  },
  {
    regex: /\b(enter\s+(?:your\s+)?(?:upi\s+)?pin|share\s+(?:your\s+)?otp|tell\s+me\s+(?:the\s+)?otp|send\s+(?:your\s+)?cvv|approve\s+(?:the\s+)?collect)\b/i,
    category: 'Credential / PIN Request',
    threatCategory: 'upi',
    title: 'Requests Secret OTP, PIN, or CVV',
    reason: 'Legitimate companies and banks never ask you to share an OTP, PIN, or approve a collect request to receive money.',
    severity: 'high',
    points: 35,
  },
  {
    regex: /\b(work\s+from\s+home|part[- ]time\s+job|earn\s+(?:rs\.?|₹|\$)?\s*[\d,]+.*daily|google\s+maps\s+review|like\s+youtube)\b/i,
    category: 'Job / Task Lure',
    threatCategory: 'job',
    title: 'Unrealistic Part-Time Job Offer',
    reason: 'Promises unusually high daily earnings for simple online tasks, a common bait for task fraud.',
    severity: 'medium',
    points: 26,
  },
  {
    regex: /\b(telegram\s+group|registration\s+fee|onboarding\s+fee|refundable\s+(?:fee|deposit)|security\s+deposit\s+via\s+upi)\b/i,
    category: 'Upfront Fee / Telegram',
    threatCategory: 'job',
    title: 'Demands Upfront Fee or Telegram Move',
    reason: 'Moves candidates to Telegram or demands a fee/deposit—legitimate employers never charge you to start a job.',
    severity: 'high',
    points: 42,
  },
  {
    regex: /\b(anydesk|teamviewer|quicksupport|rustdesk|screen\s*shar(?:e|ing))\b/i,
    category: 'Remote Access Risk',
    threatCategory: 'malware',
    title: 'Remote-Access App Request',
    reason: 'Installing screen-sharing apps for strangers lets attackers watch OTPs and drain banking apps.',
    severity: 'high',
    points: 38,
  },
  {
    regex: /\b(lottery|jackpot|congratulations!?\s+you\s+(?:have\s+)?won|lucky\s+winner|claim\s+(?:your\s+)?prize|free\s+gift\s+card)\b/i,
    category: 'Lottery / Prize Lure',
    threatCategory: 'phishing',
    title: 'Unsolicited Prize or Lottery Claim',
    reason: 'Unexpected prize offers are a classic social-engineering lure to steal fees or logins.',
    severity: 'high',
    points: 26,
  },
  {
    regex: /\b(digital\s+arrest|arrest\s+warrant|cbi|narcotics|customs\s+parcel|police\s+verification\s+fee)\b/i,
    category: 'Coercion / Impersonation',
    threatCategory: 'general',
    title: 'Law Enforcement Coercion Pattern',
    reason: 'Impersonates police or government agencies to intimidate victims into transferring money.',
    severity: 'high',
    points: 38,
  },
  {
    regex: /\b(scan\s+(?:this\s+)?qr\s+to\s+receive|qr\s+code\s+for\s+refund|cashback\s+qr)\b/i,
    category: 'QR Payment Trap',
    threatCategory: 'qr',
    title: 'Deceptive QR Code Refund Claim',
    reason: 'Scanning a QR code and entering your UPI PIN always sends money out—never receives it.',
    severity: 'high',
    points: 34,
  },
  {
    regex: /https?:\/\/[^\s]+/i,
    category: 'Embedded Link',
    threatCategory: 'phishing',
    title: 'Contains Embedded Web Link',
    reason: 'Includes a clickable link; verify the exact domain carefully before opening.',
    severity: 'low',
    points: 6,
  },
];

const SAFE_OTP_REGEX =
  /\b\d{4,8}\b[\s\S]{0,60}\b(otp|one[- ]time\s+password|verification\s+code|login\s+code|passcode)\b|\b(otp|one[- ]time\s+password|verification\s+code|login\s+code|passcode)\b[\s\S]{0,60}\b\d{4,8}\b/i;

const DO_NOT_SHARE_REGEX = /\b(do\s+not\s+share|don't\s+share|never\s+share)\b/i;

const ANDROID_RETRIEVER_HASH_REGEX = /#\d{4,8}\b|\b[A-Za-z0-9+/]{11}\b/;

export function analyzeMessageLocally(
  rawText: string,
  hasRiskyEmbeddedUrl = false
): LocalMessageAssessment {
  const text = rawText.trim();
  const hasUrl = /https?:\/\/[^\s]+/i.test(text);
  const matches: Array<{ rule: PatternRule; matchedText: string }> = [];
  let riskPoints = 0;

  for (const rule of SCAM_RULES) {
    // Skip benign "embedded link" bump if it's purely informational and handled separately
    const m = text.match(rule.regex);
    if (m && m[0]) {
      matches.push({ rule, matchedText: m[0] });
      riskPoints += rule.points;
    }
  }

  if (hasRiskyEmbeddedUrl) {
    riskPoints += 36;
  }

  const isOtpMessage = SAFE_OTP_REGEX.test(text);
  const hasShareWarning = DO_NOT_SHARE_REGEX.test(text);
  const hasAppRetrieverHash = ANDROID_RETRIEVER_HASH_REGEX.test(text);
  const highRiskRules = matches.filter((m) => m.rule.severity === 'high');

  // Detect standard legitimate transactional OTP SMS (e.g., Spinny login OTP)
  if (
    isOtpMessage &&
    hasShareWarning &&
    !hasUrl &&
    !hasRiskyEmbeddedUrl &&
    highRiskRules.length === 0
  ) {
    const brandMatch = text.match(/\b(?:login\s+on|for|to\s+access)\s+([A-Z][A-Za-z0-9&._-]{1,24})/);
    const brandLabel = brandMatch?.[1] ?? 'the service';
    const reasons: string[] = [
      `Follows the standard transactional login OTP format used by ${brandLabel} and other legitimate apps.`,
      'Explicitly warns you not to share the code with anyone—scammers try to convince you to share codes instead.',
      'Contains no suspicious web links, callback phone lures, payment requests, or account-block threats.',
    ];
    if (hasAppRetrieverHash) {
      reasons.push(
        'Includes a short verification hash/tag commonly appended automatically for Android SMS auto-fill security.'
      );
    }

    return {
      riskScore: 8,
      verdict: 'SAFE',
      flagged: false,
      threatCategory: 'general',
      summary: `This appears to be a standard, legitimate login OTP message${brandMatch?.[1] ? ` for ${brandMatch[1]}` : ''} with no phishing links or scam pressure tactics.`,
      plainLanguageReasons: reasons,
      highlightedSegments: [],
      redFlags: [],
      actionChecklist: [
        'Never share this OTP with anyone—even if a caller claims to be customer support.',
        `Only enter this code inside the official ${brandMatch?.[1] ?? 'app or website'} if you just requested a login.`,
        'If you did not try to log in, ignore the message and consider changing your account password.',
      ],
    };
  }

  // Detect benign bank/service statement alert with no link and safety disclaimer
  if (
    !hasUrl &&
    !hasRiskyEmbeddedUrl &&
    highRiskRules.length === 0 &&
    /\b(e-statement|statement\s+is\s+ready|never\s+ask\s+for\s+otp|official\s+mobile\s+app)\b/i.test(text)
  ) {
    return {
      riskScore: 10,
      verdict: 'SAFE',
      flagged: false,
      threatCategory: 'general',
      summary: 'This reads like a routine informational alert with no external phishing links or pressure tactics.',
      plainLanguageReasons: [
        'Directs you to use the official app or website rather than a clickable SMS link.',
        'Includes a standard security reminder and makes no request for OTP, PIN, or urgent payment.',
      ],
      highlightedSegments: [],
      redFlags: [],
      actionChecklist: [
        'Always open your banking or service app directly from your home screen.',
        'Never reply with personal or account credentials to text messages.',
      ],
    };
  }

  const finalScore = Math.min(98, Math.max(0, Math.round(riskPoints)));
  const verdict: Verdict =
    finalScore >= 65 ? 'HIGH RISK' : finalScore >= 32 ? 'SUSPICIOUS' : 'SAFE';

  const dominantCategory: ThreatCategory =
    highRiskRules[0]?.rule.threatCategory ?? matches[0]?.rule.threatCategory ?? 'general';

  const highlightedSegments: HighlightedSegment[] = matches
    .slice(0, 6)
    .map(({ rule, matchedText }) => ({
      text: matchedText,
      reason: rule.reason,
      severity: rule.severity,
      category: rule.category,
    }));

  const redFlags = matches.map(({ rule }) => ({
    title: rule.title,
    detail: rule.reason,
    severity: rule.severity,
  }));

  const summary =
    verdict === 'HIGH RISK'
      ? 'This message shows strong scam or phishing patterns commonly used to steal money, OTPs, or logins.'
      : verdict === 'SUSPICIOUS'
      ? 'This message contains warning signs that warrant verification before you respond or tap any link.'
      : 'No strong phishing, payment-trap, or impersonation patterns were detected in this message.';

  const plainLanguageReasons =
    matches.length > 0
      ? matches.slice(0, 5).map(({ rule }) => rule.reason)
      : [
          'No urgent threats, OTP/PIN theft phrases, or suspicious fee requests were matched.',
          'Still verify unexpected senders through an official app or known phone number.',
        ];

  const actionChecklist =
    verdict === 'HIGH RISK'
      ? [
          'Do not click links, scan QR codes, call listed numbers, or share any OTP/UPI PIN.',
          'Block and report the sender directly inside WhatsApp, SMS, or your email app.',
          'Verify any account issue by opening the company’s official app manually.',
          'If money or credentials were shared, report immediately at cybercrime.gov.in or call 1930.',
        ]
      : verdict === 'SUSPICIOUS'
      ? [
          'Pause and confirm this message through an official customer-care channel.',
          'Do not transfer money, enter a UPI PIN, or install remote-access apps.',
        ]
      : [
          'Continue verifying unexpected requests directly inside official apps.',
          'Never share OTPs, passwords, or PINs over chat, SMS, or phone calls.',
        ];

  return {
    riskScore: finalScore,
    verdict,
    flagged: finalScore >= 65,
    threatCategory: dominantCategory,
    summary,
    plainLanguageReasons,
    highlightedSegments,
    redFlags,
    actionChecklist,
  };
}

const MANIPULATION_CUE_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: 'guaranteed', regex: /\bguaranteed?\b/i },
  { label: 'upper circuit', regex: /\bupper\s+circuit\b/i },
  { label: 'multibagger', regex: /\bmulti[- ]?bagger\b/i },
  { label: 'urgent', regex: /\b(urgent|immediately|act\s+now|final\s+notice)\b/i },
  { label: 'blocked', regex: /\b(blocked|suspended|deactivated|frozen)\b/i },
  { label: 'KYC', regex: /\bkyc\b/i },
  { label: 'OTP', regex: /\botp\b/i },
  { label: 'UPI PIN', regex: /\bupi\s*pin\b/i },
  { label: 'refund', regex: /\brefund(able)?\b/i },
  { label: 'cashback', regex: /\bcashback\b/i },
  { label: 'daily profit', regex: /\b(daily\s+(?:profit|return|income)|double\s+(?:your\s+)?money|%\s*(?:return|profit))\b/i },
  { label: 'free', regex: /\bfree\b/i },
  { label: 'limited slots', regex: /\b(limited\s+(?:slots?|time|seats?)|last\s+chance|hurry)\b/i },
  { label: 'prize / winner', regex: /\b(winner|jackpot|lottery|prize|selected)\b/i },
  { label: 'fee / deposit', regex: /\b(registration\s+fee|onboarding\s+fee|security\s+deposit|processing\s+fee)\b/i },
  { label: 'Telegram', regex: /\btelegram\b/i },
  { label: 'WhatsApp', regex: /\bwhatsapp\b/i },
  { label: 'DM / call back', regex: /\b(dm\s+(?:me|us|now)|call\s+(?:now|immediately|this\s+number)|contact\s+us\s+on)\b/i },
  { label: 'remote access', regex: /\b(anydesk|teamviewer|quicksupport|screen\s*shar)\b/i },
  { label: 'authority threat', regex: /\b(digital\s+arrest|arrest\s+warrant|cbi|narcotics|customs|police)\b/i },
];

export function computeMessageForensics(rawText: string): MessageForensics {
  const text = rawText.trim();
  const words = text ? text.split(/\s+/).filter(Boolean) : [];
  const wordCount = words.length;

  const detectedCues: string[] = [];
  for (const cue of MANIPULATION_CUE_PATTERNS) {
    if (cue.regex.test(text)) {
      detectedCues.push(cue.label);
    }
  }

  // Count distinct extractable entities (numbers/codes, currency amounts, phone-like sequences, hashtags, @handles, UPI IDs)
  const entityMatches = [
    ...(text.match(/\b\d{4,12}\b/g) ?? []),
    ...(text.match(/(?:rs\.?|₹|\$)\s?[\d,]+(?:\.\d+)?/gi) ?? []),
    ...(text.match(/#[A-Za-z0-9_]+/g) ?? []),
    ...(text.match(/@[A-Za-z0-9_.-]+/g) ?? []),
    ...(text.match(/\b[a-z0-9._-]+@[a-z]{2,}\b/gi) ?? []),
    ...(text.match(/\b\d+(?:\.\d+)?%/g) ?? []),
  ];
  const entityCount = new Set(entityMatches.map((m) => m.toLowerCase())).size;

  const hasFinancial =
    /\b(stock|share|nse|bse|upper\s+circuit|guaranteed|return|profit|crypto|invest|trading|ipo|multibagger|upi|bank|refund|cashback|rs\.?|₹|\$|earn|fee|deposit|bonus|salary|loan)\b/i.test(
      text
    );
  const hasOffPlatform =
    /\b(telegram|whatsapp|t\.me|wa\.me|dm\s+me|join\s+(?:our\s+)?group|call\s+(?:now|immediately)|\+91[\s-]?\d{5}|instagram\s+dm)\b/i.test(
      text
    );
  const hasKycOrBank =
    /\b(kyc|pan|aadhaar|account\s+(?:will\s+be\s+)?blocked|suspended|sbi|hdfc|icici|axis|yono|netbanking|debit\s+card|credit\s+card)\b/i.test(
      text
    );
  const hasJob =
    /\b(work\s+from\s+home|part[- ]time|job|internship|hiring|hr\s+team|google\s+maps\s+review|youtube\s+like)\b/i.test(
      text
    );
  const hasAuthority =
    /\b(digital\s+arrest|arrest\s+warrant|cbi|narcotics|customs|police|income\s+tax|court\s+notice)\b/i.test(
      text
    );
  const hasOtpSafe =
    SAFE_OTP_REGEX.test(text) && DO_NOT_SHARE_REGEX.test(text) && !hasOffPlatform && !hasKycOrBank;

  let scamVector = 'Standard Informational';
  if (hasOtpSafe) {
    scamVector = 'Transactional OTP';
  } else if (hasAuthority) {
    scamVector = 'Coercion / Authority Lure';
  } else if (hasJob && (hasOffPlatform || hasFinancial)) {
    scamVector = 'Job + Off-Platform Lure';
  } else if (hasKycOrBank) {
    scamVector = 'Banking / KYC Lure';
  } else if (hasFinancial && hasOffPlatform) {
    scamVector = 'Financial + Off-Platform';
  } else if (hasFinancial) {
    scamVector = 'Financial / Investment';
  } else if (hasJob) {
    scamVector = 'Job / Task Fraud';
  } else if (hasOffPlatform) {
    scamVector = 'Contact / Channel Lure';
  } else if (detectedCues.length > 0) {
    scamVector = 'Social Engineering Cue';
  }

  return {
    manipulationCount: detectedCues.length,
    manipulationCues: detectedCues,
    scamVector,
    wordCount,
    entityCount,
    hasOffPlatformHandle: hasOffPlatform,
  };
}
