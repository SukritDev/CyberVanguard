import { useCallback, useEffect, useState } from 'react';
import {
  AlertTriangle,
  Award,
  CheckCircle2,
  Flame,
  GraduationCap,
  Loader2,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Trophy,
  Wifi,
} from 'lucide-react';
import { BADGE_CATALOG, calculateHygieneUpdate } from '../lib/hygiene';
import { useTheme } from '../contexts/ThemeContext';
import { fetchWithTimeout } from '../utils/fetchWithTimeout';
import type {
  AwarenessCategory,
  AwarenessChallenge,
  HygieneBadge,
  HygieneProfile,
} from '../types';

interface AwarenessHubViewProps {
  profile: HygieneProfile;
  onUpdateProfile: (next: HygieneProfile) => void;
  initialCategory?: AwarenessCategory;
  initialContext?: string;
  onClearInitialContext: () => void;
}

const CATEGORY_META: Array<{ id: AwarenessCategory; label: string; desc: string }> = [
  { id: 'phishing', label: 'Phishing Links', desc: 'Spoofed domains & fake logins' },
  { id: 'upi', label: 'Fake UPI / Banking SMS', desc: 'KYC blocks & collect requests' },
  { id: 'job', label: 'Job / Internship Scams', desc: 'Upfront fees & task fraud' },
  { id: 'qr', label: 'Malicious QR Codes', desc: 'Quishing & disguised payment QR' },
];

export function AwarenessHubView({
  profile,
  onUpdateProfile,
  initialCategory,
  initialContext,
  onClearInitialContext,
}: AwarenessHubViewProps) {
  const { mode } = useTheme();
  const [selectedCategory, setSelectedCategory] = useState<AwarenessCategory>(
    initialCategory ?? 'phishing'
  );
  const [challenge, setChallenge] = useState<AwarenessChallenge | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [pickedVerdict, setPickedVerdict] = useState<'scam' | 'safe' | null>(null);
  const [pickedFlagId, setPickedFlagId] = useState<string | null>(null);
  const [submitted, setSubmitted] = useState(false);
  const [lastOutcome, setLastOutcome] = useState<{
    verdictCorrect: boolean;
    redFlagCorrect: boolean;
    pointsDelta: number;
    newlyUnlocked: HygieneBadge[];
  } | null>(null);

  const loadChallenge = useCallback(
    async (category: AwarenessCategory, context?: string) => {
      setLoading(true);
      setError(null);
      setPickedVerdict(null);
      setPickedFlagId(null);
      setSubmitted(false);
      setLastOutcome(null);
      try {
        const resp = await fetchWithTimeout(
          '/api/awareness/challenge',
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ category, context }),
          },
          45000
        );
        const data = await resp.json();
        if (!resp.ok) {
          throw new Error(data.error || 'Could not generate challenge.');
        }
        setChallenge(data as AwarenessChallenge);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to load challenge.');
      } finally {
        setLoading(false);
      }
    },
    []
  );

  useEffect(() => {
    if (initialContext) {
      const cat = initialCategory ?? 'phishing';
      setSelectedCategory(cat);
      loadChallenge(cat, initialContext);
      onClearInitialContext();
    }
  }, [initialCategory, initialContext, loadChallenge, onClearInitialContext]);

  const handleSubmit = () => {
    if (!challenge || !pickedVerdict || !pickedFlagId) return;
    const expected = challenge.isScam ? 'scam' : 'safe';
    const verdictCorrect = pickedVerdict === expected;
    const redFlagCorrect = pickedFlagId === challenge.correctRedFlagId;

    const { updated, newlyUnlocked, pointsDelta } = calculateHygieneUpdate(profile, {
      category: challenge.category,
      verdictCorrect,
      redFlagCorrect,
    });

    onUpdateProfile(updated);
    setSubmitted(true);
    setLastOutcome({ verdictCorrect, redFlagCorrect, pointsDelta, newlyUnlocked });
  };

  const accuracy =
    profile.completedChallenges > 0
      ? Math.round((profile.correctAnswers / profile.completedChallenges) * 100)
      : 0;

  const unlockedSet = new Set(profile.badges.map((b) => b.id));
  const ringRadius = 38;
  const ringCircumference = 2 * Math.PI * ringRadius;
  const ringOffset = ringCircumference - (profile.score / 100) * ringCircumference;
  const isDark = mode === 'dark';
  const trackStroke = isDark ? 'rgba(51, 65, 85, 0.55)' : '#E2E8F0';
  const scoreStroke =
    profile.score >= 80
      ? isDark
        ? '#10B981'
        : '#059669'
      : profile.score >= 55
      ? 'var(--accent)'
      : isDark
      ? '#F59E0B'
      : '#D97706';

  return (
    <div className="space-y-6 animate-result-enter">
      {/* Top Hygiene Stats Strip */}
      <section className="grid gap-5 lg:grid-cols-12 items-stretch">
        <div className="lg:col-span-7 cv-card cv-card-hover rounded-2xl p-6 flex flex-col justify-between gap-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-5">
            <div className="space-y-1.5">
              <p className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[var(--accent-text)]">
                Detect-to-Educate Hub
              </p>
              <h1 className="font-display text-2xl sm:text-3xl font-extrabold tracking-tight text-slate-900 dark:text-slate-50">
                Personal Cyber Hygiene Score
              </h1>
              <p className="text-sm text-slate-600 dark:text-slate-400 max-w-md leading-relaxed">
                Practice 30-second simulations modeled on real phishing, UPI, job, and QR scams.
              </p>
            </div>

            {/* Animated SVG Score Ring */}
            <div className="relative h-24 w-24 shrink-0 self-start sm:self-center">
              <svg viewBox="0 0 96 96" className="h-full w-full -rotate-90" aria-hidden="true">
                <circle
                  cx="48"
                  cy="48"
                  r={ringRadius}
                  fill="none"
                  stroke={trackStroke}
                  strokeWidth="8"
                />
                <circle
                  cx="48"
                  cy="48"
                  r={ringRadius}
                  fill="none"
                  stroke={scoreStroke}
                  strokeWidth="8"
                  strokeLinecap="round"
                  strokeDasharray={ringCircumference}
                  strokeDashoffset={ringOffset}
                  style={{ transition: 'stroke-dashoffset 700ms cubic-bezier(0.16, 1, 0.3, 1)' }}
                />
              </svg>
              <div className="absolute inset-0 flex flex-col items-center justify-center">
                <span className="font-mono text-2xl font-bold tabular-nums text-slate-900 dark:text-slate-50 leading-none">
                  {profile.score}
                </span>
                <span className="font-mono text-[10px] text-slate-400 dark:text-slate-500 mt-0.5">
                  / 100
                </span>
              </div>
            </div>
          </div>

          <div className="h-2 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
            <div
              className="h-full rounded-full transition-all duration-500"
              style={{
                width: `${profile.score}%`,
                backgroundColor: scoreStroke,
              }}
            />
          </div>

          <div className="flex flex-wrap items-center gap-2.5 pt-1">
            <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-200 bg-amber-50 px-3 py-1 font-mono text-xs font-medium tabular-nums text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300">
              <Flame className="h-3.5 w-3.5" aria-hidden="true" />
              Streak: {profile.streak}
            </span>
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[var(--accent-border)] bg-[var(--accent-soft)] px-3 py-1 font-mono text-xs font-medium tabular-nums text-[var(--accent-text)]">
              <GraduationCap className="h-3.5 w-3.5" aria-hidden="true" />
              Completed: {profile.completedChallenges}
            </span>
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-200 bg-emerald-50 px-3 py-1 font-mono text-xs font-medium tabular-nums text-emerald-800 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-300">
              <Trophy className="h-3.5 w-3.5" aria-hidden="true" />
              Accuracy: {accuracy}%
            </span>
          </div>
        </div>

        {/* Category Readiness + Unlocked Defender Badges */}
        <div className="lg:col-span-5 cv-card cv-card-hover rounded-2xl p-6 flex flex-col justify-between gap-5">
          <div>
            <h2 className="font-display text-sm font-bold text-slate-900 dark:text-slate-100 mb-3">
              Category Readiness
            </h2>
            <div className="space-y-3">
              {CATEGORY_META.map((cat) => {
                const stat = profile.categories[cat.id] ?? { attempted: 0, correct: 0 };
                const pct =
                  stat.attempted > 0 ? Math.round((stat.correct / stat.attempted) * 100) : 0;
                return (
                  <div key={cat.id}>
                    <div className="flex items-center justify-between text-xs mb-1">
                      <span className="text-slate-700 dark:text-slate-300 font-medium">
                        {cat.label}
                      </span>
                      <span className="font-mono tabular-nums text-slate-500 dark:text-slate-400">
                        {stat.correct}/{stat.attempted} ({pct}%)
                      </span>
                    </div>
                    <div className="h-1.5 w-full rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                      <div
                        className="h-full rounded-full transition-all duration-300"
                        style={{
                          width: `${pct}%`,
                          backgroundColor: 'var(--accent)',
                        }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="border-t border-slate-200 dark:border-slate-800 pt-4">
            <h2 className="font-display text-xs font-bold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-2.5 flex items-center gap-1.5">
              <Award className="h-3.5 w-3.5 text-amber-500 dark:text-amber-400" aria-hidden="true" />
              Defender Badges ({profile.badges.length}/{BADGE_CATALOG.length})
            </h2>
            <div className="flex flex-wrap gap-2">
              {BADGE_CATALOG.map((badge) => {
                const unlocked = unlockedSet.has(badge.id);
                return (
                  <span
                    key={badge.id}
                    title={badge.description}
                    className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium ${
                      unlocked
                        ? 'border-emerald-200 bg-emerald-50 text-emerald-800 dark:border-emerald-500/35 dark:bg-emerald-500/15 dark:text-emerald-200'
                        : 'border-slate-200 bg-slate-50 text-slate-400 dark:border-slate-800 dark:bg-[#0B1120] dark:text-slate-500'
                    }`}
                  >
                    <Award className="h-3 w-3 shrink-0" aria-hidden="true" />
                    {badge.title}
                  </span>
                );
              })}
            </div>
          </div>
        </div>
      </section>

      {/* Active Spot-the-Scam Challenge */}
      <section className="cv-card rounded-2xl p-6 sm:p-7">
        <div className="space-y-4 border-b border-slate-200 dark:border-slate-800 pb-5">
          <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <h2 className="font-display text-xl font-bold text-slate-900 dark:text-slate-50">
                Spot the Scam Micro-Simulation
              </h2>
              <p className="text-xs sm:text-sm text-slate-600 dark:text-slate-400 mt-0.5">
                Inspect a realistic message mockup, call the verdict, and identify the strongest red flag.
              </p>
            </div>
            <button
              type="button"
              disabled={loading}
              onClick={() => loadChallenge(selectedCategory)}
              className="cv-accent-btn inline-flex items-center justify-center gap-1.5 rounded-xl px-4 py-2.5 text-xs font-semibold disabled:opacity-60 whitespace-nowrap shrink-0"
            >
              {loading ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              {challenge ? 'New Challenge' : 'Start Simulation'}
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {CATEGORY_META.map((cat) => (
              <button
                key={cat.id}
                type="button"
                disabled={loading}
                onClick={() => setSelectedCategory(cat.id)}
                className={`rounded-full px-3.5 py-1.5 text-xs font-medium whitespace-nowrap transition-all duration-200 border ${
                  selectedCategory === cat.id
                    ? 'bg-[var(--accent-soft)] text-[var(--accent-text)] border-[var(--accent-border)]'
                    : 'bg-white text-slate-600 border-slate-200 hover:text-slate-900 hover:border-slate-300 dark:bg-[#0B1120] dark:text-slate-400 dark:border-slate-800 dark:hover:text-slate-100 dark:hover:border-slate-700'
                }`}
              >
                {cat.label}
              </button>
            ))}
          </div>
        </div>

        {error && (
          <div
            className="mt-5 rounded-xl bg-red-50 border border-red-200 px-4 py-3 text-sm text-red-700 dark:bg-red-500/10 dark:border-red-500/30 dark:text-red-300"
            role="alert"
          >
            {error}
          </div>
        )}

        {loading && (
          <div className="py-10 grid gap-6 lg:grid-cols-[1.05fr_1fr]" aria-label="Loading challenge">
            <div className="h-72 rounded-3xl skeleton-shimmer border border-slate-200 dark:border-slate-800" />
            <div className="space-y-3">
              <div className="h-12 rounded-xl skeleton-shimmer" />
              <div className="h-16 rounded-xl skeleton-shimmer" />
              <div className="h-16 rounded-xl skeleton-shimmer" />
              <div className="h-16 rounded-xl skeleton-shimmer" />
            </div>
          </div>
        )}

        {!loading && !challenge && (
          <div className="py-12 text-center max-w-md mx-auto">
            <span className="mx-auto mb-4 flex h-14 w-14 items-center justify-center rounded-2xl border border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent-text)]">
              <ShieldCheck className="h-7 w-7" aria-hidden="true" />
            </span>
            <h3 className="font-display text-lg font-bold text-slate-900 dark:text-slate-50">
              Ready to test your instincts?
            </h3>
            <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
              Launch a fresh scenario, decide whether it is Safe or a Scam, and pinpoint the key clue to raise your Cyber Hygiene Score.
            </p>
            <button
              type="button"
              onClick={() => loadChallenge(selectedCategory)}
              className="cv-accent-btn mt-5 inline-flex items-center gap-2 rounded-xl px-5 py-2.5 text-sm font-semibold"
            >
              <Sparkles className="h-4 w-4" aria-hidden="true" />
              Generate Challenge
            </button>
          </div>
        )}

        {!loading && challenge && (
          <div className="mt-6 grid gap-6 lg:grid-cols-[1.05fr_1fr] items-start">
            {/* Realistic Adaptive Phone / SMS / Email Mockup Frame */}
            <div className="mx-auto w-full max-w-lg rounded-3xl border border-slate-300 bg-slate-100 p-2 shadow-[0_18px_40px_-20px_rgba(15,23,42,0.22)] dark:border-slate-700/80 dark:bg-[#070B14] dark:shadow-[0_24px_60px_-24px_rgba(0,0,0,0.85)]">
              <div className="rounded-[20px] border border-slate-200 bg-white overflow-hidden dark:border-slate-800 dark:bg-[#0F172A]">
                {/* Mockup Device Status Bar */}
                <div className="flex items-center justify-between px-4 py-2 border-b border-slate-100 text-[10px] font-mono text-slate-500 dark:border-slate-800 dark:text-slate-500">
                  <span className="tabular-nums">{challenge.timestampLabel}</span>
                  <span
                    className="h-1.5 w-12 rounded-full bg-slate-200 dark:bg-slate-800"
                    aria-hidden="true"
                  />
                  <span className="inline-flex items-center gap-1">
                    <Wifi className="h-3 w-3" aria-hidden="true" />
                    5G
                  </span>
                </div>

                {/* Sender Header */}
                <div className="flex items-center justify-between gap-3 px-4 py-3 border-b border-slate-100 bg-slate-50 dark:border-slate-800 dark:bg-[#0B1120]">
                  <div className="flex items-center gap-3 min-w-0">
                    <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-full border border-[var(--accent-border)] bg-[var(--accent-soft)] font-display text-xs font-bold text-[var(--accent-text)]">
                      {challenge.senderName.slice(0, 2).toUpperCase()}
                    </span>
                    <div className="min-w-0">
                      <p className="font-semibold text-sm text-slate-900 dark:text-slate-100 truncate">
                        {challenge.senderName}
                      </p>
                      <p className="font-mono text-[11px] text-[var(--accent-text)] truncate">
                        {challenge.senderHandle}
                      </p>
                    </div>
                  </div>
                  <span className="rounded-full border border-slate-200 bg-white px-2.5 py-0.5 font-mono text-[10px] text-slate-600 dark:border-slate-700 dark:bg-[#0F172A] dark:text-slate-300 shrink-0">
                    {challenge.channelLabel}
                  </span>
                </div>

                {/* Message Bubble Body */}
                <div className="p-4 sm:p-5 space-y-3">
                  {challenge.subject && (
                    <p className="text-xs font-semibold text-slate-700 pb-2 border-b border-slate-100 dark:text-slate-300 dark:border-slate-800">
                      Subject: {challenge.subject}
                    </p>
                  )}
                  <div className="rounded-2xl rounded-tl-sm border border-slate-200 bg-slate-50 p-4 text-sm text-slate-800 leading-relaxed whitespace-pre-wrap dark:border-slate-700/70 dark:bg-[#1E293B]/60 dark:text-slate-100">
                    {challenge.body}
                  </div>
                  <div className="flex items-center justify-between text-[11px] font-mono text-slate-400 dark:text-slate-500">
                    <span>Difficulty: {challenge.difficulty}</span>
                    {challenge.adaptedFromContext && (
                      <span className="truncate max-w-[60%]">Adapted scenario</span>
                    )}
                  </div>
                </div>
              </div>
            </div>

            {/* Tactile Decision Controls */}
            <div className="space-y-5">
              <div>
                <p className="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-2.5">
                  1. What is your verdict?
                </p>
                <div className="grid grid-cols-2 gap-3">
                  <button
                    type="button"
                    disabled={submitted}
                    onClick={() => setPickedVerdict('safe')}
                    className={`inline-flex items-center justify-center gap-2 rounded-xl border px-4 py-3 text-sm font-semibold transition-all duration-200 ${
                      pickedVerdict === 'safe'
                        ? 'bg-emerald-50 border-emerald-500 text-emerald-800 shadow-sm dark:bg-emerald-500/18 dark:border-emerald-400 dark:text-emerald-200'
                        : 'bg-white border-slate-200 text-slate-700 hover:border-emerald-400 hover:text-emerald-700 dark:bg-[#0B1120] dark:border-slate-700 dark:text-slate-300 dark:hover:border-emerald-400/60 dark:hover:text-emerald-200'
                    }`}
                  >
                    <ShieldCheck className="h-4 w-4" aria-hidden="true" />
                    Mark as Safe
                  </button>
                  <button
                    type="button"
                    disabled={submitted}
                    onClick={() => setPickedVerdict('scam')}
                    className={`inline-flex items-center justify-center gap-2 rounded-xl border px-4 py-3 text-sm font-semibold transition-all duration-200 ${
                      pickedVerdict === 'scam'
                        ? 'bg-red-50 border-red-500 text-red-800 shadow-sm dark:bg-red-500/18 dark:border-red-400 dark:text-red-200'
                        : 'bg-white border-slate-200 text-slate-700 hover:border-red-400 hover:text-red-700 dark:bg-[#0B1120] dark:border-slate-700 dark:text-slate-300 dark:hover:border-red-400/60 dark:hover:text-red-200'
                    }`}
                  >
                    <ShieldAlert className="h-4 w-4" aria-hidden="true" />
                    Flag as Scam
                  </button>
                </div>
              </div>

              <div>
                <p className="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-2.5">
                  2. Select the decisive red-flag clue:
                </p>
                <div className="space-y-2">
                  {challenge.redFlagOptions.map((opt) => {
                    const isSelected = pickedFlagId === opt.id;
                    const isCorrect = opt.id === challenge.correctRedFlagId;
                    let cls =
                      'bg-white border-slate-200 text-slate-700 hover:border-[var(--accent-border)] dark:bg-[#0B1120] dark:border-slate-800 dark:text-slate-300 dark:hover:border-slate-600';
                    if (submitted) {
                      if (isCorrect) {
                        cls =
                          'bg-emerald-50 border-emerald-500 text-emerald-900 dark:bg-emerald-500/15 dark:border-emerald-400 dark:text-emerald-100';
                      } else if (isSelected && !isCorrect) {
                        cls =
                          'bg-red-50 border-red-500 text-red-900 dark:bg-red-500/15 dark:border-red-400 dark:text-red-200';
                      }
                    } else if (isSelected) {
                      cls =
                        'bg-[var(--accent-soft)] border-[var(--accent)] text-[var(--accent-text)]';
                    }

                    return (
                      <button
                        key={opt.id}
                        type="button"
                        disabled={submitted}
                        onClick={() => setPickedFlagId(opt.id)}
                        className={`w-full rounded-xl border px-3.5 py-2.5 text-left transition-all duration-200 ${cls}`}
                      >
                        <p className="text-xs font-semibold">{opt.label}</p>
                        <p className="font-mono text-[11px] opacity-75 mt-0.5 truncate">
                          “{opt.clueSnippet}”
                        </p>
                      </button>
                    );
                  })}
                </div>
              </div>

              {!submitted ? (
                <button
                  type="button"
                  disabled={!pickedVerdict || !pickedFlagId}
                  onClick={handleSubmit}
                  className="cv-accent-btn w-full rounded-xl px-5 py-3 text-sm font-semibold disabled:opacity-40"
                >
                  Check My Answer
                </button>
              ) : (
                lastOutcome && (
                  <div
                    className={`rounded-2xl border p-4 space-y-2 animate-result-enter ${
                      lastOutcome.verdictCorrect
                        ? 'bg-emerald-50 border-emerald-200 dark:bg-emerald-500/10 dark:border-emerald-500/40'
                        : 'bg-red-50 border-red-200 dark:bg-red-500/10 dark:border-red-500/40'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="inline-flex items-center gap-1.5 text-sm font-bold text-slate-900 dark:text-slate-100">
                        {lastOutcome.verdictCorrect ? (
                          <CheckCircle2
                            className="h-4 w-4 text-emerald-600 dark:text-emerald-400"
                            aria-hidden="true"
                          />
                        ) : (
                          <AlertTriangle
                            className="h-4 w-4 text-red-600 dark:text-red-400"
                            aria-hidden="true"
                          />
                        )}
                        {lastOutcome.verdictCorrect
                          ? lastOutcome.redFlagCorrect
                            ? 'Spot on! Correct verdict & clue.'
                            : 'Right verdict — review the key clue.'
                          : `Actually, this was ${challenge.isScam ? 'a SCAM' : 'SAFE'}.`}
                      </span>
                      <span
                        className={`rounded-full px-2.5 py-0.5 font-mono text-xs font-bold tabular-nums ${
                          lastOutcome.pointsDelta >= 0
                            ? 'bg-emerald-100 text-emerald-800 dark:bg-emerald-500/20 dark:text-emerald-300'
                            : 'bg-red-100 text-red-800 dark:bg-red-500/20 dark:text-red-300'
                        }`}
                      >
                        {lastOutcome.pointsDelta >= 0
                          ? `+${lastOutcome.pointsDelta}`
                          : lastOutcome.pointsDelta}{' '}
                        pts
                      </span>
                    </div>
                    <p className="text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
                      {challenge.explanation}
                    </p>
                    <p className="text-xs text-[var(--accent-text)] font-medium">
                      Safety habit: {challenge.safetyTip}
                    </p>
                    {lastOutcome.newlyUnlocked.length > 0 && (
                      <p className="text-xs font-semibold text-amber-700 dark:text-amber-300 pt-1">
                        New badge unlocked:{' '}
                        {lastOutcome.newlyUnlocked.map((b) => b.title).join(', ')}
                      </p>
                    )}
                  </div>
                )
              )}
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
