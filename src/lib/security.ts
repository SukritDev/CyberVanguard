/**
 * Pure URL validation and SSRF defense helpers.
 * Shared by both backend inspection routes and unit tests.
 */

const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata.goog',
]);

function parseIpv4(ip: string): number[] | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return nums;
}

export function isPrivateOrReservedIp(rawIp: string): boolean {
  if (!rawIp) return true;
  const ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, '');

  // Handle IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1
  if (ip.startsWith('::ffff:')) {
    const mapped = ip.slice(7);
    if (mapped.includes('.')) {
      return isPrivateOrReservedIp(mapped);
    }
    const hexParts = mapped.split(':');
    if (hexParts.length === 2) {
      const high = parseInt(hexParts[0], 16);
      const low = parseInt(hexParts[1], 16);
      if (!Number.isNaN(high) && !Number.isNaN(low)) {
        const ipv4 = `${(high >> 8) & 0xff}.${high & 0xff}.${(low >> 8) & 0xff}.${low & 0xff}`;
        return isPrivateOrReservedIp(ipv4);
      }
    }
    return true;
  }

  const ipv4 = parseIpv4(ip);
  if (ipv4) {
    const [a, b] = ipv4;
    if (a === 0) return true; // 0.0.0.0/8 unspecified
    if (a === 10) return true; // 10.0.0.0/8 private
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 private
    if (a === 192 && b === 168) return true; // 192.168.0.0/16 private
    if (a === 192 && b === 0 && ipv4[2] === 2) return true; // TEST-NET-1
    if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
    if (a >= 224) return true; // multicast & reserved
    return false;
  }

  // IPv6 checks
  if (ip === '::' || ip === '::1' || ip === '0:0:0:0:0:0:0:1' || ip === '0:0:0:0:0:0:0:0') {
    return true;
  }
  if (ip.startsWith('fc') || ip.startsWith('fd')) return true; // fc00::/7 unique local
  if (ip.startsWith('fe8') || ip.startsWith('fe9') || ip.startsWith('fea') || ip.startsWith('feb')) {
    return true; // fe80::/10 link-local
  }
  if (ip.startsWith('ff')) return true; // multicast

  return false;
}

export interface UrlValidationResult {
  valid: boolean;
  normalized?: string;
  hostname?: string;
  error?: string;
}

export function validateAndNormalizeUrl(rawInput: string): UrlValidationResult {
  if (typeof rawInput !== 'string') {
    return { valid: false, error: 'Please enter a valid web address.' };
  }
  let candidate = rawInput.trim();
  if (!candidate) {
    return { valid: false, error: 'Please enter a URL to scan.' };
  }
  if (candidate.length > 2048) {
    return { valid: false, error: 'URL exceeds the maximum supported length.' };
  }

  // Reject dangerous non-http schemes immediately
  const lower = candidate.toLowerCase();
  if (/^(javascript|data|file|vbscript|ftp|blob):/.test(lower)) {
    return { valid: false, error: 'Only http:// and https:// web URLs can be inspected.' };
  }

  // Prepend https:// if user omitted scheme
  if (!/^https?:\/\//i.test(candidate)) {
    candidate = `https://${candidate}`;
  }

  let parsed: URL;
  try {
    parsed = new URL(candidate);
  } catch {
    return { valid: false, error: 'Invalid URL format. Check the domain and try again.' };
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { valid: false, error: 'Only http:// and https:// web URLs are allowed.' };
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
  if (!hostname || hostname.length < 2) {
    return { valid: false, error: 'URL is missing a valid hostname.' };
  }

  if (
    BLOCKED_HOSTNAMES.has(hostname) ||
    hostname.endsWith('.local') ||
    hostname.endsWith('.internal') ||
    hostname.endsWith('.localhost')
  ) {
    return {
      valid: false,
      error: 'Local and internal network addresses are blocked for safety.',
    };
  }

  // Block integer / hex / octal single-number IP tricks like http://2130706433
  if (/^\d+$/.test(hostname) || /^0x[0-9a-f]+$/i.test(hostname)) {
    return {
      valid: false,
      error: 'Obfuscated numeric host addresses are blocked for safety.',
    };
  }

  // Block literal private/reserved IPv4 or IPv6
  if ((parseIpv4(hostname) !== null || hostname.includes(':')) && isPrivateOrReservedIp(hostname)) {
    return {
      valid: false,
      error: 'Private, loopback, and reserved IP ranges cannot be scanned.',
    };
  }

  // Require at least one dot for domain names unless it's a public IPv4/IPv6
  if (!hostname.includes('.') && !hostname.includes(':')) {
    return {
      valid: false,
      error: 'Please enter a complete domain name (for example, example.com).',
    };
  }

  return {
    valid: true,
    normalized: parsed.toString(),
    hostname,
  };
}

const COMMON_BARE_TLDS = new Set([
  'com', 'in', 'org', 'net', 'gov', 'edu', 'co', 'io', 'ai', 'app', 'dev',
  'xyz', 'top', 'click', 'info', 'biz', 'me', 'tv', 'ly', 'gl', 'gd', 'gy',
  'cc', 'at', 'to', 'be', 'uk', 'us', 'au', 'ca', 'de', 'sg', 'jp', 'eu',
  'sbi', 'shop', 'site', 'online', 'live', 'support', 'vip', 'zip', 'mov',
  'tk', 'ml', 'ga', 'cf', 'gq', 'buzz', 'cam', 'icu', 'cfd', 'sbs', 'rest',
  'loan', 'work', 'link', 'club', 'pro', 'bank', 'pay', 'one', 'tech', 'store',
]);

const NON_URL_FILE_EXTS = new Set([
  'png', 'jpg', 'jpeg', 'gif', 'webp', 'svg', 'pdf', 'doc', 'docx', 'txt',
  'csv', 'json', 'xml', 'mp4', 'mp3', 'wav', 'apk', 'exe', 'html', 'htm',
]);

export function extractUrlsFromText(text: string): string[] {
  if (!text) return [];
  const results = new Set<string>();

  // 1. Explicit http(s):// URLs
  const explicitRegex = /https?:\/\/[^\s<>"{}|\\^`[\]()]+/gi;
  const explicitMatches = text.match(explicitRegex) ?? [];
  for (const raw of explicitMatches) {
    const cleaned = raw.replace(/[.,;:!?')\]"]+$/, '');
    const v = validateAndNormalizeUrl(cleaned);
    if (v.valid && v.normalized) {
      results.add(v.normalized);
    }
  }

  // 2. Bare domains & paths (e.g., bit.ly/xyz, sbi-kyc.in, login.bank.co.in/otp)
  const bareRegex =
    /(?:^|[\s(>\[,;])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?:\/[^\s<>"{}|\\^`[\](),;!?']*)?)/gi;
  let match: RegExpExecArray | null;
  while ((match = bareRegex.exec(text)) !== null) {
    const fullIndex = match.index;
    const prefix = fullIndex > 0 ? text[fullIndex - 1] : '';
    // Skip email addresses like name@example.com
    if (prefix === '@' || match[0].startsWith('@')) continue;
    const candidate = match[1].replace(/[.,;:!?')\]"]+$/, '');
    // Skip if preceded by :// (already handled above)
    if (candidate.startsWith('http://') || candidate.startsWith('https://')) continue;
    // Also check text directly before candidate for '@'
    const candStart = text.indexOf(candidate, fullIndex);
    if (candStart > 0 && (text[candStart - 1] === '@' || text[candStart - 1] === '/')) {
      continue;
    }

    const hostPart = candidate.split('/')[0].toLowerCase();
    const labels = hostPart.split('.').filter(Boolean);
    if (labels.length < 2) continue;
    const tld = labels[labels.length - 1];
    if (NON_URL_FILE_EXTS.has(tld) && !candidate.includes('/')) continue;
    if (!COMMON_BARE_TLDS.has(tld)) continue;
    // Avoid matching pure abbreviations or numeric tokens like 12.34
    if (/^\d+$/.test(labels[0]) && labels.length === 2) continue;

    const v = validateAndNormalizeUrl(`https://${candidate}`);
    if (v.valid && v.normalized) {
      // Avoid adding duplicate if an explicit URL already matches same host+path
      const alreadyPresent = Array.from(results).some((existing) => {
        try {
          const ex = new URL(existing);
          const nw = new URL(v.normalized!);
          return ex.hostname === nw.hostname && ex.pathname === nw.pathname;
        } catch {
          return false;
        }
      });
      if (!alreadyPresent) {
        results.add(v.normalized);
      }
    }
  }

  return Array.from(results).slice(0, 3);
}

export function safeExternalHref(raw: string | undefined | null): string | null {
  if (!raw || typeof raw !== 'string') return null;
  try {
    const u = new URL(raw);
    if (u.protocol === 'https:' || u.protocol === 'http:') {
      return u.toString();
    }
    return null;
  } catch {
    return null;
  }
}

const MULTI_PART_TLDS = new Set([
  'co.in', 'gov.in', 'org.in', 'net.in', 'ac.in', 'edu.in', 'res.in',
  'gen.in', 'ind.in', 'nic.in', 'mil.in', 'firm.in',
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'me.uk', 'ltd.uk', 'plc.uk',
  'com.au', 'net.au', 'org.au', 'edu.au', 'gov.au',
  'co.jp', 'ne.jp', 'or.jp', 'com.br', 'co.za', 'com.sg', 'co.nz',
]);

export function getRegistrableDomain(hostname: string): string {
  const clean = hostname.toLowerCase().replace(/\.$/, '');
  if (parseIpv4(clean) !== null || clean.includes(':')) return clean;
  const parts = clean.split('.').filter(Boolean);
  if (parts.length <= 2) return clean;
  const lastTwo = parts.slice(-2).join('.');
  if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

export function formatDomainAge(ageDays: number): string {
  if (!Number.isFinite(ageDays) || ageDays < 0) return 'Unknown';
  if (ageDays === 0) return '0 days (Today)';
  if (ageDays < 30) return `${ageDays} day${ageDays === 1 ? '' : 's'}`;
  if (ageDays < 365) {
    const months = Math.floor(ageDays / 30);
    const remDays = ageDays % 30;
    return remDays > 0 ? `${months}mo ${remDays}d` : `${months}mo`;
  }
  const years = Math.floor(ageDays / 365);
  const remDays = ageDays % 365;
  return remDays > 0 ? `${years}y ${remDays}d` : `${years}y`;
}
