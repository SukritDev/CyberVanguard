export type LanguageGroup = 'primary' | 'scheduled' | 'regional' | 'custom';

export interface LanguageOption {
  code: string;
  name: string;
  nativeName: string;
  group: LanguageGroup;
  dir: 'ltr' | 'rtl';
  shortLabel?: string;
}

export const PRIMARY_LANGUAGES: LanguageOption[] = [
  { code: 'en', name: 'English', nativeName: 'English', group: 'primary', dir: 'ltr' },
  { code: 'hi', name: 'Hindi', nativeName: 'हिन्दी', group: 'primary', dir: 'ltr' },
  { code: 'bn', name: 'Bengali', nativeName: 'বাংলা', group: 'primary', dir: 'ltr' },
];

export const SCHEDULED_OTHER_LANGUAGES: LanguageOption[] = [
  { code: 'as', name: 'Assamese', nativeName: 'অসমীয়া', group: 'scheduled', dir: 'ltr' },
  { code: 'brx', name: 'Bodo', nativeName: 'बड़ो', group: 'scheduled', dir: 'ltr' },
  { code: 'doi', name: 'Dogri', nativeName: 'डोगरी', group: 'scheduled', dir: 'ltr' },
  { code: 'gu', name: 'Gujarati', nativeName: 'ગુજરાતી', group: 'scheduled', dir: 'ltr' },
  { code: 'kn', name: 'Kannada', nativeName: 'ಕನ್ನಡ', group: 'scheduled', dir: 'ltr' },
  { code: 'ks', name: 'Kashmiri', nativeName: 'کٲشُر', group: 'scheduled', dir: 'rtl' },
  { code: 'kok', name: 'Konkani', nativeName: 'कोंकणी', group: 'scheduled', dir: 'ltr' },
  { code: 'mai', name: 'Maithili', nativeName: 'मैथिली', group: 'scheduled', dir: 'ltr' },
  { code: 'ml', name: 'Malayalam', nativeName: 'മലയാളം', group: 'scheduled', dir: 'ltr' },
  { code: 'mni', name: 'Manipuri (Meitei)', nativeName: 'ꯃꯩꯇꯩꯂꯣꯟ', group: 'scheduled', dir: 'ltr', shortLabel: 'Manipuri' },
  { code: 'mr', name: 'Marathi', nativeName: 'मराठी', group: 'scheduled', dir: 'ltr' },
  { code: 'ne', name: 'Nepali', nativeName: 'नेपाली', group: 'scheduled', dir: 'ltr' },
  { code: 'or', name: 'Odia', nativeName: 'ଓଡ଼ିଆ', group: 'scheduled', dir: 'ltr' },
  { code: 'pa', name: 'Punjabi', nativeName: 'ਪੰਜਾਬੀ', group: 'scheduled', dir: 'ltr' },
  { code: 'sa', name: 'Sanskrit', nativeName: 'संस्कृतम्', group: 'scheduled', dir: 'ltr' },
  { code: 'sat', name: 'Santali', nativeName: 'ᱥᱟᱱᱛᱟᱲᱤ', group: 'scheduled', dir: 'ltr' },
  { code: 'sd', name: 'Sindhi', nativeName: 'سنڌي', group: 'scheduled', dir: 'rtl' },
  { code: 'ta', name: 'Tamil', nativeName: 'தமிழ்', group: 'scheduled', dir: 'ltr' },
  { code: 'te', name: 'Telugu', nativeName: 'తెలుగు', group: 'scheduled', dir: 'ltr' },
  { code: 'ur', name: 'Urdu', nativeName: 'اردو', group: 'scheduled', dir: 'rtl' },
];

export const REGIONAL_LANGUAGES: LanguageOption[] = [
  { code: 'bho', name: 'Bhojpuri', nativeName: 'भोजपुरी', group: 'regional', dir: 'ltr' },
  { code: 'raj', name: 'Rajasthani / Marwari', nativeName: 'राजस्थानी', group: 'regional', dir: 'ltr', shortLabel: 'Rajasthani' },
  { code: 'hne', name: 'Chhattisgarhi', nativeName: 'छत्तीसगढ़ी', group: 'regional', dir: 'ltr' },
  { code: 'bgc', name: 'Haryanvi', nativeName: 'हरियाणवी', group: 'regional', dir: 'ltr' },
  { code: 'tcy', name: 'Tulu', nativeName: 'ತುಳು', group: 'regional', dir: 'ltr' },
  { code: 'gbm', name: 'Garhwali', nativeName: 'गढ़वाली', group: 'regional', dir: 'ltr' },
  { code: 'kfy', name: 'Kumaoni', nativeName: 'कुमाऊँनी', group: 'regional', dir: 'ltr' },
  { code: 'hi-latn', name: 'Hinglish', nativeName: 'Hinglish (Roman)', group: 'regional', dir: 'ltr', shortLabel: 'Hinglish' },
];

/** All 22 Eighth Schedule Indian languages = Hindi, Bengali + 20 remaining */
export const ALL_SCHEDULED_22_COUNT = 22;

export const ALL_LANGUAGES: LanguageOption[] = [
  ...PRIMARY_LANGUAGES,
  ...SCHEDULED_OTHER_LANGUAGES,
  ...REGIONAL_LANGUAGES,
];

export const DEFAULT_LANG_STORAGE_KEY = 'cybervanguard_default_lang_v1';

const RTL_CODE_SET = new Set(['ur', 'ks', 'sd', 'ar', 'fa', 'ps']);

export function sanitizeCustomLanguageName(raw: string): string {
  if (typeof raw !== 'string') return '';
  // Allow letters (Latin + Unicode scripts), spaces, hyphens, parentheses, slashes — strip control/injection chars
  return raw
    .replace(/[\u0000-\u001F\u007F<>`{}[\]\\;"'=$#@!*^~|]/g, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 40);
}

export function normalizeLanguageKey(codeOrName: string, isCustom = false): string {
  const cleaned = String(codeOrName ?? '')
    .trim()
    .toLowerCase();
  if (!isCustom) {
    return cleaned.slice(0, 24) || 'en';
  }
  const slug = cleaned
    .replace(/[^a-z0-9\u0900-\u0dff-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 32);
  return `custom:${slug || 'lang'}`;
}

export function isRtlLanguage(code: string, name?: string): boolean {
  const c = (code || '').toLowerCase();
  if (RTL_CODE_SET.has(c)) return true;
  if (name && /\b(urdu|kashmiri|sindhi|arabic|persian|farsi|pashto)\b/i.test(name)) {
    return true;
  }
  return false;
}

export function findLanguageByCode(code: string): LanguageOption | undefined {
  const normalized = (code || '').toLowerCase();
  return ALL_LANGUAGES.find((l) => l.code.toLowerCase() === normalized);
}

export function isPrimaryLanguageCode(code: string): boolean {
  return code === 'en' || code === 'hi' || code === 'bn';
}

export function resolveLanguageOption(
  code: string,
  fallbackName?: string
): LanguageOption {
  const known = findLanguageByCode(code);
  if (known) return known;
  const cleanName = sanitizeCustomLanguageName(fallbackName || code.replace(/^custom:/, '')) || 'Custom';
  return {
    code: normalizeLanguageKey(cleanName, true),
    name: cleanName,
    nativeName: cleanName,
    group: 'custom',
    dir: isRtlLanguage(code, cleanName) ? 'rtl' : 'ltr',
    shortLabel: cleanName.length > 14 ? `${cleanName.slice(0, 12)}…` : cleanName,
  };
}

export function loadSavedDefaultLanguage(): LanguageOption | null {
  try {
    const raw = window.localStorage.getItem(DEFAULT_LANG_STORAGE_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<LanguageOption>;
    if (!parsed?.code) return null;
    if (parsed.code === 'en') return PRIMARY_LANGUAGES[0];
    return resolveLanguageOption(parsed.code, parsed.name);
  } catch {
    return null;
  }
}

export function saveDefaultLanguage(option: LanguageOption | null): void {
  try {
    if (!option || option.code === 'en') {
      window.localStorage.removeItem(DEFAULT_LANG_STORAGE_KEY);
      return;
    }
    window.localStorage.setItem(
      DEFAULT_LANG_STORAGE_KEY,
      JSON.stringify({
        code: option.code,
        name: option.name,
        nativeName: option.nativeName,
        dir: option.dir,
        group: option.group,
      })
    );
  } catch {
    // Ignore storage quota errors
  }
}
