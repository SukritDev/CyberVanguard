import { type FormEvent, useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  Check,
  ChevronDown,
  Globe2,
  Search,
  Sparkles,
  X,
} from 'lucide-react';
import {
  ALL_SCHEDULED_22_COUNT,
  PRIMARY_LANGUAGES,
  REGIONAL_LANGUAGES,
  SCHEDULED_OTHER_LANGUAGES,
  isRtlLanguage,
  normalizeLanguageKey,
  sanitizeCustomLanguageName,
  type LanguageOption,
} from '../constants/languages';

interface LanguagePickerPopoverProps {
  selectedCode: string;
  selectedName?: string;
  disabled?: boolean;
  defaultLanguageCode: string | null;
  onSelectLanguage: (option: LanguageOption) => void;
  onToggleSaveDefault: (save: boolean) => void;
}

const SCHEDULED_22_LIST: LanguageOption[] = [
  ...PRIMARY_LANGUAGES.filter((l) => l.code === 'hi' || l.code === 'bn'),
  ...SCHEDULED_OTHER_LANGUAGES,
].sort((a, b) => a.name.localeCompare(b.name));

export function LanguagePickerPopover({
  selectedCode,
  disabled = false,
  defaultLanguageCode,
  onSelectLanguage,
  onToggleSaveDefault,
}: LanguagePickerPopoverProps) {
  const [open, setOpen] = useState(false);
  const [isMobile, setIsMobile] = useState(() =>
    typeof window !== 'undefined' ? window.innerWidth < 640 : false
  );
  const [query, setQuery] = useState('');
  const [customInput, setCustomInput] = useState('');
  const [customError, setCustomError] = useState<string | null>(null);
  const containerRef = useRef<HTMLDivElement>(null);
  const dialogRef = useRef<HTMLDivElement>(null);
  const searchInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const mq = window.matchMedia('(max-width: 639px)');
    const sync = () => setIsMobile(mq.matches);
    sync();
    mq.addEventListener('change', sync);
    return () => mq.removeEventListener('change', sync);
  }, []);

  useEffect(() => {
    if (!open) return;

    const timer = window.setTimeout(() => {
      searchInputRef.current?.focus();
    }, 30);

    const handleOutside = (event: MouseEvent) => {
      const target = event.target as Node;
      if (
        !containerRef.current?.contains(target) &&
        !dialogRef.current?.contains(target)
      ) {
        setOpen(false);
      }
    };

    const handleKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setOpen(false);
      }
    };

    document.addEventListener('mousedown', handleOutside);
    document.addEventListener('keydown', handleKey);
    return () => {
      window.clearTimeout(timer);
      document.removeEventListener('mousedown', handleOutside);
      document.removeEventListener('keydown', handleKey);
    };
  }, [open]);

  const normalizedQuery = query.trim().toLowerCase();

  const matches = (option: LanguageOption) => {
    if (!normalizedQuery) return true;
    return (
      option.name.toLowerCase().includes(normalizedQuery) ||
      option.nativeName.toLowerCase().includes(normalizedQuery) ||
      option.code.toLowerCase().includes(normalizedQuery)
    );
  };

  const filteredScheduled = useMemo(
    () => SCHEDULED_22_LIST.filter(matches),
    [normalizedQuery]
  );

  const filteredRegional = useMemo(
    () => REGIONAL_LANGUAGES.filter(matches),
    [normalizedQuery]
  );

  const isSavedDefault =
    Boolean(defaultLanguageCode) &&
    defaultLanguageCode !== 'en' &&
    defaultLanguageCode === selectedCode;

  const handleChoose = (option: LanguageOption) => {
    setCustomError(null);
    setOpen(false);
    setQuery('');
    onSelectLanguage(option);
  };

  const handleCustomSubmit = (e: FormEvent) => {
    e.preventDefault();
    const clean = sanitizeCustomLanguageName(customInput);
    if (clean.length < 2) {
      setCustomError('Enter at least 2 characters (e.g. Banglish, Tanglish).');
      return;
    }
    const key = normalizeLanguageKey(clean, true);
    const customOption: LanguageOption = {
      code: key,
      name: clean,
      nativeName: clean,
      group: 'custom',
      dir: isRtlLanguage(key, clean) ? 'rtl' : 'ltr',
      shortLabel: clean.length > 14 ? `${clean.slice(0, 12)}…` : clean,
    };
    setCustomError(null);
    setCustomInput('');
    setQuery('');
    setOpen(false);
    onSelectLanguage(customOption);
  };

  return (
    <div ref={containerRef} className="relative">
      <button
        type="button"
        disabled={disabled}
        aria-expanded={open}
        aria-haspopup="dialog"
        onClick={() => setOpen((prev) => !prev)}
        className={`inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-xs font-medium whitespace-nowrap transition-all duration-200 ${
          open
            ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]'
            : 'text-slate-600 hover:bg-white/70 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800/80 dark:hover:text-slate-100'
        } disabled:opacity-50`}
      >
        <Globe2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>+ More Languages</span>
        <ChevronDown
          className={`h-3 w-3 transition-transform duration-150 ${open ? 'rotate-180' : ''}`}
          aria-hidden="true"
        />
      </button>

      {open &&
        (() => {
          const dialogContent = (
            <div
              ref={dialogRef}
              role="dialog"
              aria-label="Choose explanation language"
              className={
                isMobile
                  ? 'fixed inset-x-3 bottom-3 z-[80] max-h-[78dvh] flex flex-col rounded-2xl border border-slate-200 bg-white shadow-2xl dark:border-slate-700/80 dark:bg-[#0F172A] overflow-hidden animate-result-enter'
                  : 'absolute right-0 top-full mt-2 z-50 w-[340px] max-w-[calc(100vw-2rem)] flex flex-col rounded-2xl border border-slate-200 bg-white shadow-2xl dark:border-slate-700/80 dark:bg-[#0F172A] overflow-hidden animate-result-enter'
              }
            >
            {/* Header & Search */}
            <div className="p-3 border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0B1120]">
              <div className="flex items-center justify-between gap-2 mb-2">
                <div className="flex items-center gap-1.5">
                  <Globe2 className="h-3.5 w-3.5 text-[var(--accent-text)]" aria-hidden="true" />
                  <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                    All Indian &amp; Regional Languages
                  </span>
                </div>
                <button
                  type="button"
                  onClick={() => setOpen(false)}
                  className="rounded-lg p-1 text-slate-400 hover:bg-slate-200/70 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200 transition-colors"
                  aria-label="Close language picker"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              </div>

              <div className="relative">
                <Search
                  className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-slate-400"
                  aria-hidden="true"
                />
                <input
                  ref={searchInputRef}
                  type="search"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="Search language in English or native script..."
                  aria-label="Search language"
                  className="w-full rounded-xl border border-slate-200 bg-white py-2 pl-8 pr-3 text-xs text-slate-900 placeholder:text-slate-400 focus:border-[var(--accent)] focus:outline-none focus:ring-2 focus:ring-[var(--accent-ring)] dark:border-slate-700 dark:bg-[#0F172A] dark:text-slate-100 dark:placeholder:text-slate-500"
                />
              </div>
            </div>

            {/* Scrollable Language Groups */}
            <div className="max-h-[270px] overflow-y-auto p-2 space-y-3">
              {filteredScheduled.length > 0 && (
                <div>
                  <div className="px-2 pb-1.5 flex items-center justify-between text-[10px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                    <span>Scheduled Indian Languages ({ALL_SCHEDULED_22_COUNT})</span>
                    {normalizedQuery && (
                      <span className="tabular-nums">{filteredScheduled.length} found</span>
                    )}
                  </div>
                  <div className="grid grid-cols-2 gap-1">
                    {filteredScheduled.map((opt) => {
                      const active = selectedCode === opt.code;
                      return (
                        <button
                          key={opt.code}
                          type="button"
                          onClick={() => handleChoose(opt)}
                          className={`group flex items-center justify-between gap-1.5 rounded-xl px-2.5 py-2 text-left transition-colors ${
                            active
                              ? 'bg-[var(--accent-soft)] text-[var(--accent-text)] border border-[var(--accent-border)]'
                              : 'border border-transparent hover:bg-slate-100 dark:hover:bg-slate-800/80 text-slate-800 dark:text-slate-200'
                          }`}
                        >
                          <span className="min-w-0 flex-1 text-left">
                            <span
                              dir={opt.dir}
                              className="inline-block max-w-full truncate align-bottom text-xs font-semibold font-multilingual leading-snug"
                            >
                              {opt.nativeName}
                            </span>
                            <span className="mt-0.5 flex items-center gap-1 text-[10px] text-slate-500 dark:text-slate-400 truncate">
                              <span>{opt.shortLabel ?? opt.name}</span>
                              {opt.dir === 'rtl' && (
                                <span className="rounded bg-slate-200/80 px-1 py-px font-mono text-[9px] text-slate-600 dark:bg-slate-700/70 dark:text-slate-300">
                                  RTL
                                </span>
                              )}
                            </span>
                          </span>
                          {active && (
                            <Check className="h-3.5 w-3.5 shrink-0 text-[var(--accent-text)]" aria-hidden="true" />
                          )}
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              {filteredRegional.length > 0 && (
                <div>
                  <div className="px-2 pb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                    Popular Regional &amp; Hinglish
                  </div>
                  <div className="grid grid-cols-2 gap-1">
                    {filteredRegional.map((opt) => {
                      const active = selectedCode === opt.code;
                      return (
                        <button
                          key={opt.code}
                          type="button"
                          onClick={() => handleChoose(opt)}
                          className={`flex items-center justify-between gap-1.5 rounded-xl px-2.5 py-2 text-left transition-colors ${
                            active
                              ? 'bg-[var(--accent-soft)] text-[var(--accent-text)] border border-[var(--accent-border)]'
                              : 'border border-transparent hover:bg-slate-100 dark:hover:bg-slate-800/80 text-slate-800 dark:text-slate-200'
                          }`}
                        >
                          <span className="min-w-0 flex-1">
                            <span className="block truncate text-xs font-semibold font-multilingual leading-snug">
                              {opt.nativeName}
                            </span>
                            <span className="mt-0.5 block truncate text-[10px] text-slate-500 dark:text-slate-400">
                              {opt.shortLabel ?? opt.name}
                            </span>
                          </span>
                          {active && (
                            <Check className="h-3.5 w-3.5 shrink-0 text-[var(--accent-text)]" aria-hidden="true" />
                          )}
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              {filteredScheduled.length === 0 && filteredRegional.length === 0 && (
                <div className="px-3 py-4 text-center text-xs text-slate-500 dark:text-slate-400">
                  No listed match for “{query.trim()}”. Enter it below as a custom language.
                </div>
              )}
            </div>

            {/* Custom Regional Language Input */}
            <form
              onSubmit={handleCustomSubmit}
              className="p-3 border-t border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#0B1120] space-y-2"
            >
              <label
                htmlFor="cv-custom-language-input"
                className="flex items-center gap-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400"
              >
                <Sparkles className="h-3 w-3 text-[var(--accent-text)]" aria-hidden="true" />
                <span>Other Regional Language</span>
              </label>
              <div className="flex items-center gap-1.5">
                <input
                  id="cv-custom-language-input"
                  type="text"
                  maxLength={40}
                  value={customInput}
                  onChange={(e) => {
                    setCustomInput(e.target.value);
                    if (customError) setCustomError(null);
                  }}
                  placeholder="e.g. Banglish, Tanglish, Nagpuri, Mizo"
                  className="min-w-0 flex-1 rounded-xl border border-slate-200 bg-white px-2.5 py-1.5 text-xs text-slate-900 placeholder:text-slate-400 focus:border-[var(--accent)] focus:outline-none focus:ring-2 focus:ring-[var(--accent-ring)] dark:border-slate-700 dark:bg-[#0F172A] dark:text-slate-100 dark:placeholder:text-slate-500"
                />
                <button
                  type="submit"
                  className="cv-accent-btn shrink-0 rounded-xl px-3 py-1.5 text-xs font-semibold"
                >
                  Translate
                </button>
              </div>
              {customError && (
                <p className="text-[11px] text-amber-700 dark:text-amber-400">{customError}</p>
              )}

              {/* Save as Default Toggle */}
              <div className="pt-2 mt-1 border-t border-slate-200/80 dark:border-slate-800/80 flex items-center justify-between gap-2">
                <label
                  htmlFor="cv-default-lang-toggle"
                  className="text-[11px] text-slate-600 dark:text-slate-300 leading-tight cursor-pointer select-none"
                >
                  Save as default language for future scans
                </label>
                <button
                  id="cv-default-lang-toggle"
                  type="button"
                  role="switch"
                  aria-checked={isSavedDefault}
                  disabled={selectedCode === 'en'}
                  title={
                    selectedCode === 'en'
                      ? 'Select a non-English language first to save it as default'
                      : 'Automatically translate future scans into this language'
                  }
                  onClick={() => onToggleSaveDefault(!isSavedDefault)}
                  className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors ${
                    isSavedDefault
                      ? 'bg-[var(--accent)]'
                      : 'bg-slate-300 dark:bg-slate-700'
                  } disabled:opacity-40`}
                >
                  <span
                    className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white shadow-sm transition-transform ${
                      isSavedDefault ? 'translate-x-4.5' : 'translate-x-1'
                    }`}
                  />
                </button>
              </div>
            </form>
          </div>
          );

          if (isMobile) {
            return createPortal(
              <>
                <div
                  className="fixed inset-0 z-[75] bg-slate-950/35 backdrop-blur-[1px]"
                  aria-hidden="true"
                  onClick={() => setOpen(false)}
                />
                {dialogContent}
              </>,
              document.body
            );
          }

          return dialogContent;
        })()}
    </div>
  );
}
