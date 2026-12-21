import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  Globe,
  GraduationCap,
  Languages,
  PhoneCall,
  Printer,
  QrCode,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import {
  PRIMARY_LANGUAGES,
  isPrimaryLanguageCode,
  isRtlLanguage,
  loadSavedDefaultLanguage,
  resolveLanguageOption,
  saveDefaultLanguage,
  type LanguageOption,
} from '../constants/languages';
import { safeExternalHref } from '../lib/security';
import { fetchWithTimeout } from '../utils/fetchWithTimeout';
import { buildPlainTextSummary, downloadHtmlReport } from '../utils/exportReport';
import { LanguagePickerPopover } from './LanguagePickerPopover';
import type {
  AwarenessCategory,
  HighlightedSegment,
  ScanReport,
  TranslatedContent,
} from '../types';

interface RedFlagReportProps {
  report: ScanReport;
  onSaveTranslation: (reportId: string, translation: TranslatedContent) => void;
  onPracticeThreat: (category: AwarenessCategory, context: string) => void;
}

interface TextToken {
  text: string;
  segment?: HighlightedSegment;
}

function buildHighlightedTokens(
  sourceText: string,
  segments: HighlightedSegment[]
): TextToken[] {
  if (!sourceText || !segments.length) return [{ text: sourceText }];

  const valid = segments
    .filter((s) => s.text && s.text.trim().length >= 2)
    .sort((a, b) => b.text.length - a.text.length);

  const lowerSource = sourceText.toLowerCase();
  const used = new Array<boolean>(sourceText.length).fill(false);
  const ranges: Array<{ start: number; end: number; segment: HighlightedSegment }> = [];

  for (const seg of valid) {
    const needle = seg.text.trim().toLowerCase();
    let idx = lowerSource.indexOf(needle);
    while (idx !== -1) {
      const end = idx + needle.length;
      let overlaps = false;
      for (let i = idx; i < end; i++) {
        if (used[i]) {
          overlaps = true;
          break;
        }
      }
      if (!overlaps) {
        for (let i = idx; i < end; i++) used[i] = true;
        ranges.push({ start: idx, end, segment: seg });
        break;
      }
      idx = lowerSource.indexOf(needle, idx + 1);
    }
  }

  if (ranges.length === 0) return [{ text: sourceText }];
  ranges.sort((a, b) => a.start - b.start);

  const tokens: TextToken[] = [];
  let cursor = 0;
  for (const r of ranges) {
    if (r.start > cursor) {
      tokens.push({ text: sourceText.slice(cursor, r.start) });
    }
    tokens.push({
      text: sourceText.slice(r.start, r.end),
      segment: r.segment,
    });
    cursor = r.end;
  }
  if (cursor < sourceText.length) {
    tokens.push({ text: sourceText.slice(cursor) });
  }
  return tokens;
}

function mapThreatToAwarenessCategory(threat: ScanReport['threatCategory']): AwarenessCategory {
  if (threat === 'upi') return 'upi';
  if (threat === 'job') return 'job';
  if (threat === 'qr') return 'qr';
  return 'phishing';
}

export function RedFlagReport({
  report,
  onSaveTranslation,
  onPracticeThreat,
}: RedFlagReportProps) {
  const [defaultLang, setDefaultLang] = useState<LanguageOption | null>(() =>
    loadSavedDefaultLanguage()
  );
  const [selectedOption, setSelectedOption] = useState<LanguageOption>(PRIMARY_LANGUAGES[0]);
  const [translating, setTranslating] = useState(false);
  const [translatingTarget, setTranslatingTarget] = useState<LanguageOption | null>(null);
  const [retryState, setRetryState] = useState<{
    option: LanguageOption;
    fallbackLabel: string;
  } | null>(null);
  const [activeSegment, setActiveSegment] = useState<HighlightedSegment | null>(null);
  const [checkedSteps, setCheckedSteps] = useState<Record<number, boolean>>({});
  const [copied, setCopied] = useState(false);

  const requestSeqRef = useRef(0);
  const reportRef = useRef(report);
  reportRef.current = report;

  const selectedLang = selectedOption.code;
  const activeTranslation =
    selectedLang === 'en' ? null : report.translations?.[selectedLang] ?? null;

  const activeDir: 'ltr' | 'rtl' =
    selectedLang === 'en'
      ? 'ltr'
      : activeTranslation?.dir ??
        (isRtlLanguage(selectedOption.code, selectedOption.name) ? 'rtl' : 'ltr');

  const isNonEnglishScript = selectedLang !== 'en' && selectedLang !== 'hi-latn';
  const scriptTextClass =
    activeDir === 'rtl'
      ? 'font-multilingual script-rtl'
      : isNonEnglishScript
      ? 'font-multilingual script-indic'
      : selectedLang === 'hi-latn'
      ? 'font-multilingual leading-relaxed'
      : '';

  const requestTranslation = async (
    target: LanguageOption,
    previousOption: LanguageOption
  ) => {
    const currentReport = reportRef.current;
    const seq = ++requestSeqRef.current;

    setRetryState(null);
    setActiveSegment(null);

    if (target.code === 'en') {
      setTranslating(false);
      setTranslatingTarget(null);
      setSelectedOption(PRIMARY_LANGUAGES[0]);
      return;
    }

    if (currentReport.translations?.[target.code]) {
      setTranslating(false);
      setTranslatingTarget(null);
      setSelectedOption(target);
      return;
    }

    setTranslating(true);
    setTranslatingTarget(target);
    try {
      const resp = await fetchWithTimeout(
        '/api/translate',
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            scanId: currentReport.id,
            targetLanguageCode: target.code,
            targetLanguageName: target.name,
            isCustom: target.group === 'custom',
            payload: {
              verdict: currentReport.verdict,
              summary: currentReport.summary,
              plainLanguageReasons: currentReport.plainLanguageReasons,
              actionChecklist: currentReport.actionChecklist,
              redFlags: currentReport.redFlags.slice(0, 8).map((f) => ({
                id: f.id,
                title: f.title,
                detail: f.detail,
              })),
              highlightedSegments: currentReport.highlightedSegments.slice(0, 8).map((s) => ({
                category: s.category,
                reason: s.reason,
              })),
            },
          }),
        },
        45000
      );
      const data = await resp.json();
      if (!resp.ok) {
        throw new Error(data.error || 'Translation unavailable.');
      }

      if (seq !== requestSeqRef.current) return;

      const normalized: TranslatedContent = {
        language: typeof data.language === 'string' ? data.language : target.code,
        languageName:
          typeof data.languageName === 'string' ? data.languageName : target.name,
        dir:
          data.dir === 'rtl' || isRtlLanguage(target.code, target.name) ? 'rtl' : 'ltr',
        verdictLabel:
          typeof data.verdictLabel === 'string' ? data.verdictLabel : undefined,
        summary: data.summary,
        plainLanguageReasons: Array.isArray(data.plainLanguageReasons)
          ? data.plainLanguageReasons
          : currentReport.plainLanguageReasons,
        actionChecklist: Array.isArray(data.actionChecklist)
          ? data.actionChecklist
          : currentReport.actionChecklist,
        redFlags: Array.isArray(data.redFlags) ? data.redFlags : undefined,
        highlightedSegments: Array.isArray(data.highlightedSegments)
          ? data.highlightedSegments
          : undefined,
        translatedAt:
          typeof data.translatedAt === 'string'
            ? data.translatedAt
            : new Date().toISOString(),
      };

      onSaveTranslation(currentReport.id, normalized);
      setSelectedOption(resolveLanguageOption(normalized.language, normalized.languageName));
    } catch {
      if (seq !== requestSeqRef.current) return;
      // Keep the previously readable text visible and surface a calm inline retry banner
      setSelectedOption(previousOption);
      setRetryState({
        option: target,
        fallbackLabel: previousOption.name,
      });
    } finally {
      if (seq === requestSeqRef.current) {
        setTranslating(false);
        setTranslatingTarget(null);
      }
    }
  };

  // Reset UI view state when switching to a different scan report; auto-apply saved default language
  useEffect(() => {
    requestSeqRef.current += 1;
    setRetryState(null);
    setActiveSegment(null);
    setCheckedSteps({});
    setCopied(false);
    setTranslating(false);
    setTranslatingTarget(null);

    const saved = loadSavedDefaultLanguage();
    setDefaultLang(saved);

    if (saved && saved.code !== 'en') {
      if (report.translations?.[saved.code]) {
        setSelectedOption(saved);
      } else {
        setSelectedOption(PRIMARY_LANGUAGES[0]);
        void requestTranslation(saved, PRIMARY_LANGUAGES[0]);
      }
    } else {
      setSelectedOption(PRIMARY_LANGUAGES[0]);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [report.id]);

  const handleLanguageSelect = (option: LanguageOption) => {
    if (option.code === selectedOption.code && !retryState) return;
    void requestTranslation(option, selectedOption);
  };

  const handleToggleSaveDefault = (save: boolean) => {
    if (save && selectedOption.code !== 'en') {
      saveDefaultLanguage(selectedOption);
      setDefaultLang(selectedOption);
    } else {
      saveDefaultLanguage(null);
      setDefaultLang(null);
    }
  };

  const displaySegments = useMemo<HighlightedSegment[]>(() => {
    if (!activeTranslation?.highlightedSegments?.length) {
      return report.highlightedSegments;
    }
    return report.highlightedSegments.map((seg, idx) => {
      const tr = activeTranslation.highlightedSegments?.[idx];
      if (!tr) return seg;
      return {
        ...seg,
        category: tr.category || seg.category,
        reason: tr.reason || seg.reason,
      };
    });
  }, [activeTranslation, report.highlightedSegments]);

  const displayRedFlags = useMemo(() => {
    if (!activeTranslation?.redFlags?.length) {
      return report.redFlags;
    }
    const byId = new Map(activeTranslation.redFlags.map((f) => [f.id, f]));
    return report.redFlags.map((flag, idx) => {
      const tr = byId.get(flag.id) ?? activeTranslation.redFlags?.[idx];
      if (!tr) return flag;
      return {
        ...flag,
        title: tr.title || flag.title,
        detail: tr.detail || flag.detail,
      };
    });
  }, [activeTranslation, report.redFlags]);

  const tokens = useMemo(
    () => buildHighlightedTokens(report.analyzedText, displaySegments),
    [report.analyzedText, displaySegments]
  );

  const activeContent = activeTranslation
    ? {
        summary: activeTranslation.summary,
        plainLanguageReasons: activeTranslation.plainLanguageReasons,
        actionChecklist: activeTranslation.actionChecklist,
        verdictLabel: activeTranslation.verdictLabel,
      }
    : {
        summary: report.summary,
        plainLanguageReasons: report.plainLanguageReasons,
        actionChecklist: report.actionChecklist,
        verdictLabel: undefined,
      };

  const handleExportHtml = () => {
    downloadHtmlReport(
      report,
      {
        summary: activeContent.summary,
        plainLanguageReasons: activeContent.plainLanguageReasons,
        actionChecklist: activeContent.actionChecklist,
        redFlags: displayRedFlags,
        verdictLabel: activeContent.verdictLabel,
      },
      selectedLang,
      {
        name: selectedOption.name,
        dir: activeDir,
      }
    );
  };

  const handleCopySummary = async () => {
    const text = buildPlainTextSummary(
      report,
      {
        summary: activeContent.summary,
        plainLanguageReasons: activeContent.plainLanguageReasons,
        actionChecklist: activeContent.actionChecklist,
        redFlags: displayRedFlags,
        verdictLabel: activeContent.verdictLabel,
      },
      selectedLang,
      {
        name: selectedOption.name,
        dir: activeDir,
      }
    );
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        ta.remove();
      }
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  };

  const showDynamicPill = !isPrimaryLanguageCode(selectedOption.code);

  const scannedDate = new Date(report.scannedAt);
  const formattedLocal = scannedDate.toLocaleString(undefined, {
    dateStyle: 'medium',
    timeStyle: 'medium',
  });
  const formattedUtc = `${scannedDate.toISOString().replace('T', ' ').slice(0, 19)} UTC`;

  return (
    <section aria-label="Explainable AI Red-Flag Report" className="space-y-5">
      {/* Middle Explainability Row: 2-column desktop split */}
      <div className="grid gap-5 lg:grid-cols-2 items-stretch">
        {/* Left Panel: Red-Flag Inspector */}
        <div className="cv-card cv-card-hover rounded-2xl p-5 sm:p-6 flex flex-col">
          <div className="flex flex-wrap items-start justify-between gap-2 mb-4">
            <div>
              <h2 className="font-display text-base font-bold text-slate-900 dark:text-slate-100">
                Red-Flag Inspector
              </h2>
              <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
                {report.highlightedSegments.length > 0
                  ? 'Hover or click highlighted phrases to inspect risk rationale'
                  : 'No deceptive phrases flagged in this input'}
              </p>
            </div>
            <span className="rounded-full border border-slate-200 bg-slate-50 px-2.5 py-0.5 font-mono text-[11px] tabular-nums text-slate-600 dark:border-slate-700 dark:bg-slate-800/70 dark:text-slate-400">
              {displaySegments.length} highlight{displaySegments.length === 1 ? '' : 's'}
            </span>
          </div>

          {report.qrDecoded && report.qrPayloadText && (
            <div className="mb-3 flex items-start gap-2 rounded-xl border border-[var(--accent-border)] bg-[var(--accent-soft)] px-3 py-2 text-xs">
              <QrCode className="h-4 w-4 shrink-0 text-[var(--accent-text)] mt-0.5" aria-hidden="true" />
              <div className="min-w-0">
                <span className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[var(--accent-text)]">
                  Client-Decoded QR Payload
                </span>
                <p className="font-mono text-slate-900 dark:text-slate-100 break-all mt-0.5">
                  {report.qrPayloadText}
                </p>
              </div>
            </div>
          )}

          <div className="rounded-xl bg-slate-50 border border-slate-200 p-4 font-mono text-xs sm:text-sm leading-7 text-slate-800 break-words whitespace-pre-wrap dark:bg-[#0B1120] dark:border-slate-800 dark:text-slate-200">
            {tokens.map((tok, idx) => {
              if (!tok.segment) {
                return <span key={idx}>{tok.text}</span>;
              }
              const sevClass =
                tok.segment.severity === 'high'
                  ? 'bg-red-100/90 text-red-900 border-b-2 border-red-500 hover:bg-red-200/80 dark:bg-red-500/20 dark:text-red-200 dark:border-red-400 dark:hover:bg-red-500/30'
                  : tok.segment.severity === 'medium'
                  ? 'bg-amber-100/90 text-amber-900 border-b-2 border-amber-500 hover:bg-amber-200/80 dark:bg-amber-500/20 dark:text-amber-200 dark:border-amber-400 dark:hover:bg-amber-500/30'
                  : 'bg-[var(--accent-soft)] text-[var(--accent-text)] border-b-2 border-[var(--accent)] hover:opacity-90';
              return (
                <button
                  key={idx}
                  type="button"
                  onMouseEnter={() => setActiveSegment(tok.segment!)}
                  onFocus={() => setActiveSegment(tok.segment!)}
                  onClick={() => setActiveSegment(tok.segment!)}
                  className={`inline rounded-sm px-1 py-0.5 mx-0.5 font-mono text-left transition-colors ${sevClass}`}
                  title={`${tok.segment.category}: ${tok.segment.reason}`}
                >
                  {tok.text}
                </button>
              );
            })}
          </div>

          {activeSegment ? (
            <div
              dir={activeDir}
              className="mt-4 flex items-start gap-3 rounded-xl border border-slate-200 bg-slate-50 p-3.5 text-sm dark:border-slate-700/80 dark:bg-[#0B1120]"
            >
              <AlertTriangle
                className={`h-4 w-4 mt-0.5 shrink-0 ${
                  activeSegment.severity === 'high'
                    ? 'text-red-600 dark:text-red-400'
                    : activeSegment.severity === 'medium'
                    ? 'text-amber-600 dark:text-amber-400'
                    : 'text-[var(--accent-text)]'
                }`}
                aria-hidden="true"
              />
              <div className={`min-w-0 flex-1 ${scriptTextClass}`}>
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-semibold text-xs text-slate-900 dark:text-slate-100">
                    {activeSegment.category}
                  </span>
                  <span
                    dir="ltr"
                    className="font-mono text-[11px] text-slate-500 dark:text-slate-400"
                  >
                    “{activeSegment.text}”
                  </span>
                </div>
                <p className="mt-1 text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
                  {activeSegment.reason}
                </p>
              </div>
            </div>
          ) : (
            displaySegments.length > 0 && (
              <div className="mt-4 space-y-2.5 flex-1">
                {displaySegments.slice(0, 4).map((seg, i) => (
                  <button
                    key={i}
                    type="button"
                    dir={activeDir}
                    onClick={() => setActiveSegment(seg)}
                    className={`w-full flex items-start gap-2.5 rounded-xl border border-slate-200/80 bg-slate-50/70 px-3 py-2.5 text-xs hover:border-[var(--accent-border)] hover:bg-[var(--accent-soft)]/50 dark:border-slate-800 dark:bg-[#0B1120] dark:hover:border-slate-700 transition-all duration-200 ${
                      activeDir === 'rtl' ? 'text-right' : 'text-left'
                    }`}
                  >
                    <span
                      className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${
                        seg.severity === 'high'
                          ? 'bg-red-600 dark:bg-red-400'
                          : seg.severity === 'medium'
                          ? 'bg-amber-600 dark:bg-amber-400'
                          : 'bg-[var(--accent)]'
                      }`}
                      aria-hidden="true"
                    />
                    <div className={`min-w-0 flex-1 ${scriptTextClass}`}>
                      <span className="font-semibold text-slate-900 dark:text-slate-100">
                        {seg.category}
                      </span>
                      <span className="mx-1.5 text-slate-300 dark:text-slate-600">·</span>
                      <span dir="ltr" className="font-mono text-slate-600 dark:text-slate-400">
                        “{seg.text}”
                      </span>
                      <p className="mt-0.5 text-slate-600 dark:text-slate-400 leading-relaxed">
                        {seg.reason}
                      </p>
                    </div>
                  </button>
                ))}
              </div>
            )
          )}

          {/* Compact Indicator List */}
          {displayRedFlags.length > 0 && (
            <div className="mt-5 pt-4 border-t border-slate-200 dark:border-slate-800">
              <p className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 mb-2">
                Detected Indicators ({displayRedFlags.length})
              </p>
              <div className="divide-y divide-slate-100 dark:divide-slate-800/70">
                {displayRedFlags.slice(0, 5).map((flag) => (
                  <div
                    key={flag.id}
                    className="flex items-center justify-between gap-3 py-1.5 text-xs"
                  >
                    <span
                      dir={activeDir}
                      className={`text-slate-700 dark:text-slate-300 truncate ${scriptTextClass}`}
                      title={flag.detail}
                    >
                      {flag.title}
                    </span>
                    <span
                      className={`rounded-full px-2 py-0.5 font-mono text-[10px] font-semibold shrink-0 ${
                        flag.severity === 'high'
                          ? 'bg-red-50 text-red-700 dark:bg-red-500/15 dark:text-red-300'
                          : flag.severity === 'medium'
                          ? 'bg-amber-50 text-amber-800 dark:bg-amber-500/15 dark:text-amber-300'
                          : 'bg-[var(--accent-soft)] text-[var(--accent-text)]'
                      }`}
                    >
                      {flag.severity} · {flag.source}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Right Panel: Plain-Language Breakdown with Multilingual Picker */}
        <div className="cv-card cv-card-hover rounded-2xl p-5 sm:p-6 flex flex-col">
          <div className="flex flex-wrap items-center justify-between gap-2.5 mb-4">
            <div className="flex flex-wrap items-center gap-2 min-w-0">
              <Languages className="h-4 w-4 text-[var(--accent-text)] shrink-0" aria-hidden="true" />
              <h2 className="font-display text-base font-bold text-slate-900 dark:text-slate-100">
                Plain-Language Breakdown
              </h2>
              {activeContent.verdictLabel && selectedLang !== 'en' && (
                <span
                  dir={activeDir}
                  title={`Verdict: ${report.verdict}`}
                  className={`inline-flex items-center rounded-full px-2.5 py-0.5 text-[11px] font-semibold font-multilingual border ${
                    report.verdict === 'HIGH RISK'
                      ? 'border-red-200 bg-red-50 text-red-700 dark:border-red-500/35 dark:bg-red-500/15 dark:text-red-300'
                      : report.verdict === 'SUSPICIOUS'
                      ? 'border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/35 dark:bg-amber-500/15 dark:text-amber-300'
                      : 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/35 dark:bg-emerald-500/15 dark:text-emerald-300'
                  }`}
                >
                  {activeContent.verdictLabel}
                </span>
              )}
            </div>

            <div
              className="flex flex-wrap items-center gap-0.5 rounded-2xl sm:rounded-full border border-slate-200 bg-slate-100 p-0.5 dark:border-slate-800 dark:bg-[#070B14] no-print max-w-full"
              role="group"
              aria-label="Translate explanation language"
            >
              {PRIMARY_LANGUAGES.map((lang) => {
                const active = selectedLang === lang.code;
                return (
                  <button
                    key={lang.code}
                    type="button"
                    disabled={translating}
                    onClick={() => handleLanguageSelect(lang)}
                    className={`rounded-full px-2.5 py-1 text-xs font-medium whitespace-nowrap font-multilingual transition-all duration-200 ${
                      active
                        ? 'bg-white text-[var(--accent-text)] shadow-sm dark:bg-slate-800'
                        : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                    } disabled:opacity-60`}
                  >
                    {lang.nativeName}
                  </button>
                );
              })}

              {showDynamicPill && (
                <button
                  type="button"
                  disabled={translating}
                  onClick={() => handleLanguageSelect(selectedOption)}
                  dir={selectedOption.dir}
                  title={`${selectedOption.name} (${selectedOption.nativeName})`}
                  className="max-w-[140px] truncate rounded-full px-2.5 py-1 text-xs font-semibold whitespace-nowrap font-multilingual bg-white text-[var(--accent-text)] shadow-sm ring-1 ring-[var(--accent-border)] dark:bg-slate-800"
                >
                  {selectedOption.group === 'custom'
                    ? selectedOption.shortLabel ?? selectedOption.name
                    : selectedOption.nativeName}
                </button>
              )}

              <LanguagePickerPopover
                selectedCode={selectedOption.code}
                selectedName={selectedOption.name}
                disabled={translating}
                defaultLanguageCode={defaultLang?.code ?? null}
                onSelectLanguage={handleLanguageSelect}
                onToggleSaveDefault={handleToggleSaveDefault}
              />
            </div>
          </div>

          {retryState && (
            <div
              className="mb-3 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-200 bg-amber-50 px-3 py-2 text-xs text-amber-900 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-200"
              role="alert"
            >
              <span>
                Translation temporarily unavailable — showing{' '}
                <strong>{retryState.fallbackLabel}</strong>.
              </span>
              <button
                type="button"
                onClick={() => void requestTranslation(retryState.option, selectedOption)}
                className="inline-flex items-center gap-1 rounded-lg border border-amber-300 bg-white px-2.5 py-1 text-[11px] font-semibold text-amber-900 hover:bg-amber-100 dark:border-amber-500/40 dark:bg-amber-500/15 dark:text-amber-200 dark:hover:bg-amber-500/25 transition-colors whitespace-nowrap"
              >
                <RotateCcw className="h-3 w-3" aria-hidden="true" />
                Try again
              </button>
            </div>
          )}

          {translating ? (
            <div className="space-y-3 py-2" aria-label="Translating report">
              <p className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                Translating safety explanation into{' '}
                <span className="font-semibold text-slate-700 dark:text-slate-200">
                  {translatingTarget?.name ?? 'selected language'}
                </span>
                …
              </p>
              <div className="h-5 w-4/5 rounded-lg skeleton-shimmer" />
              <div className="h-4 w-full rounded-lg skeleton-shimmer" />
              <div className="h-4 w-11/12 rounded-lg skeleton-shimmer" />
              <div className="h-4 w-3/4 rounded-lg skeleton-shimmer" />
            </div>
          ) : (
            <div dir={activeDir} className={`space-y-4 flex-1 ${scriptTextClass}`}>
              <p className="text-sm sm:text-[15px] text-slate-900 dark:text-slate-100 leading-relaxed font-medium">
                {activeContent.summary}
              </p>

              <ul className="space-y-3">
                {activeContent.plainLanguageReasons.map((reason, idx) => (
                  <li
                    key={idx}
                    className="flex items-start gap-3 text-sm text-slate-700 dark:text-slate-300 leading-relaxed"
                  >
                    {report.verdict === 'SAFE' ? (
                      <CheckCircle2
                        className="h-4 w-4 mt-1 shrink-0 text-emerald-600 dark:text-emerald-400"
                        aria-hidden="true"
                      />
                    ) : (
                      <AlertTriangle
                        className={`h-4 w-4 mt-1 shrink-0 ${
                          report.verdict === 'HIGH RISK'
                            ? 'text-red-600 dark:text-red-400'
                            : 'text-amber-600 dark:text-amber-400'
                        }`}
                        aria-hidden="true"
                      />
                    )}
                    <span className="flex-1 min-w-0">{reason}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}

          {/* Timestamp Footer Meta */}
          <div className="mt-5 pt-3 border-t border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2 font-mono text-[11px] tabular-nums text-slate-400 dark:text-slate-500">
            <div className="flex flex-wrap items-center gap-2">
              <span>{formattedLocal}</span>
              <span aria-hidden="true">·</span>
              <span>{formattedUtc}</span>
            </div>
            {selectedLang !== 'en' && (
              <span className="font-sans text-[11px] text-slate-500 dark:text-slate-400">
                {selectedOption.name}
                {activeDir === 'rtl' ? ' · RTL' : ''}
              </span>
            )}
          </div>
        </div>
      </div>

      {/* Bottom Action Strip: Verified Sources + Recommended Next Steps + Report Actions */}
      <div className="cv-card rounded-2xl p-5 sm:p-6 space-y-6">
        <div className="grid gap-6 lg:grid-cols-2">
          {/* Recommended Next Steps */}
          <div className="space-y-3">
            <div className="flex items-center gap-2">
              <ShieldCheck
                className="h-4 w-4 text-emerald-600 dark:text-emerald-400"
                aria-hidden="true"
              />
              <h3 className="font-display text-sm font-bold text-slate-900 dark:text-slate-100">
                Recommended Next Steps
              </h3>
            </div>

            {report.verdict === 'HIGH RISK' && (
              <div className="flex items-start gap-3 rounded-xl border border-red-200 bg-red-50 p-3.5 text-xs text-red-900 dark:border-red-500/35 dark:bg-red-500/10 dark:text-red-200">
                <ShieldAlert
                  className="h-4 w-4 shrink-0 text-red-600 dark:text-red-400 mt-0.5"
                  aria-hidden="true"
                />
                <div className="leading-relaxed">
                  <span className="font-semibold text-red-950 dark:text-red-100">
                    Emergency Cyber Fraud Support:
                  </span>{' '}
                  If money, OTPs, or credentials were shared, immediately report at{' '}
                  <a
                    href="https://cybercrime.gov.in"
                    target="_blank"
                    rel="noopener noreferrer"
                    className="font-mono font-semibold underline decoration-red-400 hover:text-red-950 dark:hover:text-white"
                  >
                    cybercrime.gov.in
                  </a>{' '}
                  or call Helpline{' '}
                  <span className="inline-flex items-center gap-1 font-mono font-bold text-red-950 dark:text-white">
                    <PhoneCall className="h-3 w-3" aria-hidden="true" />
                    1930
                  </span>
                  .
                </div>
              </div>
            )}

            <ul className="space-y-2">
              {activeContent.actionChecklist.map((step, idx) => {
                const done = Boolean(checkedSteps[idx]);
                return (
                  <li key={idx}>
                    <button
                      type="button"
                      dir={activeDir}
                      onClick={() =>
                        setCheckedSteps((prev) => ({ ...prev, [idx]: !prev[idx] }))
                      }
                      className={`w-full flex items-start gap-3 rounded-xl border border-slate-200 bg-slate-50/70 px-3.5 py-2.5 text-xs sm:text-sm transition-all duration-200 hover:border-[var(--accent-border)] dark:border-slate-800 dark:bg-[#0B1120] dark:hover:border-slate-700 ${
                        activeDir === 'rtl' ? 'text-right' : 'text-left'
                      }`}
                    >
                      <span
                        className={`mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded border transition-colors ${
                          done
                            ? 'bg-emerald-600 border-emerald-600 text-white dark:bg-emerald-500 dark:border-emerald-500 dark:text-[#070B14]'
                            : 'border-slate-300 bg-white dark:border-slate-600 dark:bg-transparent'
                        }`}
                        aria-hidden="true"
                      >
                        {done && <Check className="h-3 w-3 stroke-[3]" />}
                      </span>
                      <span
                        className={`flex-1 min-w-0 leading-relaxed ${scriptTextClass} ${
                          done
                            ? 'line-through text-slate-400 dark:text-slate-500'
                            : 'text-slate-700 dark:text-slate-300'
                        }`}
                      >
                        {step}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ul>
          </div>

          {/* Verified Web Sources */}
          <div className="space-y-3">
            <div className="flex items-center gap-2">
              <Globe className="h-4 w-4 text-[var(--accent-text)]" aria-hidden="true" />
              <h3 className="font-display text-sm font-bold text-slate-900 dark:text-slate-100">
                Verified Web Sources
              </h3>
            </div>

            {report.citations.length > 0 ? (
              <div className="flex flex-wrap gap-2">
                {report.citations.map((src, idx) => {
                  const href = safeExternalHref(src.url);
                  if (!href) return null;
                  return (
                    <a
                      key={idx}
                      href={href}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="group inline-flex max-w-full items-center gap-2 rounded-full border border-slate-200 bg-slate-50 px-3.5 py-2 text-xs text-slate-700 hover:border-[var(--accent-border)] hover:bg-[var(--accent-soft)] hover:text-[var(--accent-text)] dark:border-slate-700/80 dark:bg-[#0B1120] dark:text-slate-300 transition-all duration-200"
                    >
                      <span className="truncate max-w-[240px] font-medium">{src.title}</span>
                      <ExternalLink
                        className="h-3.5 w-3.5 shrink-0 text-slate-400 group-hover:text-[var(--accent-text)]"
                        aria-hidden="true"
                      />
                    </a>
                  );
                })}
              </div>
            ) : (
              <div className="inline-flex items-start gap-2.5 rounded-xl border border-slate-200 bg-slate-50 px-4 py-3 text-xs text-slate-600 leading-relaxed dark:border-slate-800 dark:bg-[#0B1120] dark:text-slate-400">
                <Globe className="h-4 w-4 shrink-0 text-slate-400 mt-0.5" aria-hidden="true" />
                <span>
                  {report.usedGrounding
                    ? 'Grounded web check completed · No public matches found for this input.'
                    : report.aiNote || 'Live telemetry + AI heuristic analysis.'}
                </span>
              </div>
            )}
          </div>
        </div>

        {/* Clean Action Buttons Bar */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 dark:border-slate-800 pt-5 no-print">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleExportHtml}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-4 py-2 text-xs font-medium text-slate-700 hover:border-slate-300 hover:bg-slate-50 dark:border-slate-700 dark:bg-transparent dark:text-slate-300 dark:hover:border-slate-600 dark:hover:text-slate-100 transition-all duration-200 whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              Export Report
            </button>
            <button
              type="button"
              onClick={() => window.print()}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:border-slate-300 hover:bg-slate-50 dark:border-slate-700 dark:bg-transparent dark:text-slate-300 dark:hover:border-slate-600 dark:hover:text-slate-100 transition-all duration-200 whitespace-nowrap"
              aria-label="Print or save PDF report"
            >
              <Printer className="h-3.5 w-3.5" aria-hidden="true" />
              Print / PDF
            </button>
            <button
              type="button"
              onClick={handleCopySummary}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-200 bg-white px-3.5 py-2 text-xs font-medium text-slate-700 hover:border-slate-300 hover:bg-slate-50 dark:border-slate-700 dark:bg-transparent dark:text-slate-300 dark:hover:border-slate-600 dark:hover:text-slate-100 transition-all duration-200 whitespace-nowrap"
            >
              {copied ? (
                <>
                  <Check className="h-3.5 w-3.5 text-emerald-600 dark:text-emerald-400" aria-hidden="true" />
                  <span className="text-emerald-700 dark:text-emerald-300">Copied!</span>
                </>
              ) : (
                <>
                  <Copy className="h-3.5 w-3.5" aria-hidden="true" />
                  Copy Summary
                </>
              )}
            </button>
          </div>

          <button
            type="button"
            onClick={() =>
              onPracticeThreat(
                mapThreatToAwarenessCategory(report.threatCategory),
                `${report.summary} ${report.inputPreview}`
              )
            }
            className="inline-flex items-center gap-2 rounded-xl border border-[var(--accent-border)] bg-[var(--accent-soft)] px-4 py-2 text-xs font-semibold text-[var(--accent-text)] hover:opacity-90 transition-all duration-200 whitespace-nowrap"
          >
            <GraduationCap className="h-4 w-4" aria-hidden="true" />
            Practice Similar Scam Quiz
          </button>
        </div>
      </div>
    </section>
  );
}
