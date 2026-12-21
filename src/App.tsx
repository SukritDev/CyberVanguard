import { useCallback, useEffect, useState } from 'react';
import { LiveClockHeader, type ActiveTab } from './components/LiveClockHeader';
import { ScannerView } from './components/ScannerView';
import { RedFlagReport } from './components/RedFlagReport';
import { AwarenessHubView } from './components/AwarenessHubView';
import { ThreatFeedHistoryView } from './components/ThreatFeedHistoryView';
import { AboutModal } from './components/AboutModal';
import { createDefaultHygieneProfile } from './lib/hygiene';
import type {
  AwarenessCategory,
  HygieneProfile,
  ScanReport,
  TranslatedContent,
} from './types';

const HISTORY_STORAGE_KEY = 'cyberkavach_scan_history_v1';
const HYGIENE_STORAGE_KEY = 'cyberkavach_hygiene_profile_v1';

function loadScanHistory(): ScanReport[] {
  try {
    const raw = window.localStorage.getItem(HISTORY_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.slice(0, 25) : [];
  } catch {
    return [];
  }
}

function loadHygieneProfile(): HygieneProfile {
  try {
    const raw = window.localStorage.getItem(HYGIENE_STORAGE_KEY);
    if (!raw) return createDefaultHygieneProfile();
    const parsed = JSON.parse(raw) as HygieneProfile;
    if (typeof parsed?.score === 'number' && parsed?.categories) {
      return parsed;
    }
    return createDefaultHygieneProfile();
  } catch {
    return createDefaultHygieneProfile();
  }
}

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('scanner');
  const [history, setHistory] = useState<ScanReport[]>(() => loadScanHistory());
  const [currentReport, setCurrentReport] = useState<ScanReport | null>(
    () => loadScanHistory()[0] ?? null
  );
  const [hygieneProfile, setHygieneProfile] = useState<HygieneProfile>(() =>
    loadHygieneProfile()
  );

  const [quizSeed, setQuizSeed] = useState<{
    category: AwarenessCategory;
    context: string;
  } | null>(null);
  const [aboutOpen, setAboutOpen] = useState(false);

  useEffect(() => {
    try {
      window.localStorage.setItem(HISTORY_STORAGE_KEY, JSON.stringify(history.slice(0, 25)));
    } catch {
      // Ignore storage quota errors
    }
  }, [history]);

  useEffect(() => {
    try {
      window.localStorage.setItem(HYGIENE_STORAGE_KEY, JSON.stringify(hygieneProfile));
    } catch {
      // Ignore storage quota errors
    }
  }, [hygieneProfile]);

  const handleScanComplete = useCallback((report: ScanReport) => {
    setCurrentReport(report);
    setHistory((prev) => [report, ...prev.filter((r) => r.id !== report.id)].slice(0, 25));
  }, []);

  const handleSaveTranslation = useCallback(
    (reportId: string, translation: TranslatedContent) => {
      setCurrentReport((prev) => {
        if (!prev || prev.id !== reportId) return prev;
        return {
          ...prev,
          translations: { ...(prev.translations ?? {}), [translation.language]: translation },
        };
      });
      setHistory((prev) =>
        prev.map((item) =>
          item.id === reportId
            ? {
                ...item,
                translations: { ...(item.translations ?? {}), [translation.language]: translation },
              }
            : item
        )
      );
    },
    []
  );

  const handlePracticeThreat = useCallback(
    (category: AwarenessCategory, context: string) => {
      setQuizSeed({ category, context });
      setActiveTab('awareness');
      window.scrollTo({ top: 0, behavior: 'smooth' });
    },
    []
  );

  const handleClearQuizSeed = useCallback(() => {
    setQuizSeed(null);
  }, []);

  const handleReopenReport = useCallback((report: ScanReport) => {
    setCurrentReport(report);
    setActiveTab('report');
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  const handleClearHistory = useCallback(() => {
    setHistory([]);
    setCurrentReport(null);
  }, []);

  const handleResetReport = useCallback(() => {
    setCurrentReport(null);
  }, []);

  return (
    <div className="min-h-screen flex flex-col cv-canvas text-[#334155] dark:text-[#CBD5E1] transition-colors duration-200">
      <div
        className="pointer-events-none fixed inset-x-0 top-0 h-[540px] cv-hero-glow z-0"
        aria-hidden="true"
      />

      <LiveClockHeader
        activeTab={activeTab}
        onTabChange={setActiveTab}
        hasReport={Boolean(currentReport)}
        historyCount={history.length}
        onOpenAbout={() => setAboutOpen(true)}
      />

      <main className="relative z-10 flex-1 mx-auto w-full max-w-7xl px-4 sm:px-6 lg:px-8 py-6 sm:py-8">
        {activeTab === 'scanner' && (
          <ScannerView
            currentReport={currentReport}
            onScanComplete={handleScanComplete}
            onResetReport={handleResetReport}
            onSaveTranslation={handleSaveTranslation}
            onPracticeThreat={handlePracticeThreat}
          />
        )}

        {activeTab === 'report' && currentReport && (
          <div className="space-y-5 animate-result-enter">
            <div className="flex flex-wrap items-center justify-between gap-3 no-print">
              <button
                type="button"
                onClick={() => setActiveTab('scanner')}
                className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-white px-3.5 py-1.5 text-xs font-medium text-[var(--accent-text)] shadow-xs hover:border-[var(--accent-border)] hover:bg-[var(--accent-soft)] dark:border-slate-800 dark:bg-slate-900 dark:hover:border-[var(--accent-border)] transition-all duration-200"
              >
                ← Back to Threat Scanner
              </button>
              <span className="font-mono text-xs tabular-nums text-[#64748B] dark:text-[#64748B]">
                Report ID: {currentReport.id}
              </span>
            </div>
            <RedFlagReport
              report={currentReport}
              onSaveTranslation={handleSaveTranslation}
              onPracticeThreat={handlePracticeThreat}
            />
          </div>
        )}

        {activeTab === 'awareness' && (
          <AwarenessHubView
            profile={hygieneProfile}
            onUpdateProfile={setHygieneProfile}
            initialCategory={quizSeed?.category}
            initialContext={quizSeed?.context}
            onClearInitialContext={handleClearQuizSeed}
          />
        )}

        {activeTab === 'feed' && (
          <ThreatFeedHistoryView
            history={history}
            onReopenReport={handleReopenReport}
            onClearHistory={handleClearHistory}
            onTurnIntoQuiz={handlePracticeThreat}
          />
        )}
      </main>

      <footer className="relative z-10 border-t border-slate-200 bg-white/80 dark:border-slate-800/80 dark:bg-[#0B1120]/80 backdrop-blur-md no-print transition-colors duration-200">
        <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8 py-5 flex flex-col sm:flex-row items-center justify-between gap-2 text-center sm:text-left">
          <div className="flex flex-wrap items-center justify-center sm:justify-start gap-2">
            <p className="font-display text-xs font-semibold text-[#0F172A] dark:text-[#F8FAFC] tracking-tight">
              CyberVanguard — Built for THE CODE VIBES HACKATHON 2.0
            </p>
            <span className="hidden sm:inline text-slate-300 dark:text-slate-700" aria-hidden="true">·</span>
            <button
              type="button"
              onClick={() => setAboutOpen(true)}
              className="text-xs font-medium text-[var(--accent-text)] hover:underline underline-offset-2"
            >
              About &amp; Architecture
            </button>
          </div>
          <p className="text-xs text-[#64748B] dark:text-[#94A3B8]">
            Team: The Innovengers • Sohini Rudra • Sudipta Mondal • Sukrit Sarkar
          </p>
        </div>
      </footer>

      <AboutModal open={aboutOpen} onClose={() => setAboutOpen(false)} />
    </div>
  );
}
