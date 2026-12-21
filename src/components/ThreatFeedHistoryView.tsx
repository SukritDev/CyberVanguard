import { useCallback, useEffect, useState } from 'react';
import {
  AlertCircle,
  ExternalLink,
  GraduationCap,
  History,
  Loader2,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { safeExternalHref } from '../lib/security';
import { fetchWithTimeout } from '../utils/fetchWithTimeout';
import type {
  AwarenessCategory,
  ScanReport,
  Severity,
  ThreatFeedResponse,
} from '../types';

interface ThreatFeedHistoryViewProps {
  history: ScanReport[];
  onReopenReport: (report: ScanReport) => void;
  onClearHistory: () => void;
  onTurnIntoQuiz: (category: AwarenessCategory, context: string) => void;
}

function mapThreatToAwareness(category: string): AwarenessCategory {
  if (category === 'upi') return 'upi';
  if (category === 'job') return 'job';
  if (category === 'qr') return 'qr';
  return 'phishing';
}

export function ThreatFeedHistoryView({
  history,
  onReopenReport,
  onClearHistory,
  onTurnIntoQuiz,
}: ThreatFeedHistoryViewProps) {
  const [feed, setFeed] = useState<ThreatFeedResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [regionFilter, setRegionFilter] = useState<'all' | 'India' | 'Global'>('all');
  const [severityFilter, setSeverityFilter] = useState<'all' | Severity>('all');
  const [confirmingClear, setConfirmingClear] = useState(false);

  const fetchFeed = useCallback(async (forceRefresh = false) => {
    setLoading(true);
    setError(null);
    try {
      const resp = await fetchWithTimeout(
        `/api/threat-feed${forceRefresh ? '?refresh=1' : ''}`,
        {},
        45000
      );
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Could not load live threat feed.');
      setFeed(data as ThreatFeedResponse);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to fetch threat feed.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchFeed(false);
  }, [fetchFeed]);

  const filteredItems = (feed?.items ?? []).filter((item) => {
    if (regionFilter !== 'all' && item.region !== regionFilter) return false;
    if (severityFilter !== 'all' && item.severity !== severityFilter) return false;
    return true;
  });

  return (
    <div className="space-y-8 animate-result-enter">
      {/* Live Threat Pulse */}
      <section className="space-y-5">
        <div className="flex flex-col gap-4 md:flex-row md:items-end md:justify-between">
          <div>
            <p className="font-mono text-[11px] font-semibold uppercase tracking-wider text-[var(--accent-text)]">
              Live Threat Pulse
            </p>
            <h1 className="mt-1 font-display text-2xl sm:text-3xl font-extrabold tracking-tight text-slate-900 dark:text-slate-50">
              Global &amp; India Cyber Threat Feed
            </h1>
            <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
              Real-time advisories from the CISA Known Exploited Vulnerabilities catalog and live web alerts.
            </p>
          </div>

          <button
            type="button"
            disabled={loading}
            onClick={() => fetchFeed(true)}
            className="inline-flex items-center justify-center gap-2 rounded-xl border border-[var(--accent-border)] bg-[var(--accent-soft)] px-4 py-2.5 text-xs font-semibold text-[var(--accent-text)] hover:opacity-90 disabled:opacity-60 transition-all duration-200 whitespace-nowrap shrink-0"
          >
            {loading ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            Refresh Live Feed
          </button>
        </div>

        {/* Filter Bar */}
        <div className="cv-card rounded-2xl px-4 py-3 flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex flex-wrap items-center gap-2">
            {(['all', 'critical', 'high', 'medium'] as const).map((sev) => (
              <button
                key={sev}
                type="button"
                onClick={() => setSeverityFilter(sev)}
                className={`rounded-full px-3 py-1 text-xs font-medium capitalize whitespace-nowrap transition-all duration-200 border ${
                  severityFilter === sev
                    ? 'bg-[var(--accent-soft)] text-[var(--accent-text)] border-[var(--accent-border)]'
                    : 'text-slate-600 border-transparent hover:text-slate-900 hover:bg-slate-100 dark:text-slate-400 dark:hover:text-slate-100 dark:hover:bg-slate-800/70'
                }`}
              >
                {sev === 'all' ? 'All' : sev}
              </button>
            ))}
            <span
              className="h-4 w-px bg-slate-200 dark:bg-slate-800 mx-1 hidden sm:inline-block"
              aria-hidden="true"
            />
            {(['all', 'India', 'Global'] as const).map((reg) => (
              <button
                key={reg}
                type="button"
                onClick={() => setRegionFilter(reg)}
                className={`rounded-full px-3 py-1 text-xs font-medium whitespace-nowrap transition-all duration-200 ${
                  regionFilter === reg
                    ? 'bg-slate-900 text-white dark:bg-slate-700 dark:text-slate-50'
                    : 'text-slate-500 hover:text-slate-900 hover:bg-slate-100 dark:text-slate-400 dark:hover:text-slate-100 dark:hover:bg-slate-800/70'
                }`}
              >
                {reg === 'all' ? 'All Regions' : reg}
              </button>
            ))}
          </div>

          {feed && (
            <p className="font-mono text-[11px] tabular-nums text-slate-500 dark:text-slate-400">
              Updated{' '}
              {new Date(feed.fetchedAt).toLocaleTimeString(undefined, {
                hour12: false,
                hour: '2-digit',
                minute: '2-digit',
                second: '2-digit',
              })}{' '}
              · CISA KEV: {feed.sourcesStatus.cisa.ok ? `${feed.sourcesStatus.cisa.count} live` : 'timeout'} · Web Intel:{' '}
              {feed.sourcesStatus.geminiSearch.ok
                ? `${feed.sourcesStatus.geminiSearch.count} live`
                : 'unavailable'}
            </p>
          )}
        </div>

        {feed &&
          (!feed.sourcesStatus.geminiSearch.ok || !feed.sourcesStatus.cisa.ok) &&
          feed.items.length > 0 && (
            <div className="flex items-center gap-2 rounded-xl bg-amber-50 border border-amber-200 px-4 py-2.5 text-xs text-amber-800 dark:bg-amber-500/10 dark:border-amber-500/25 dark:text-amber-200">
              <AlertCircle
                className="h-3.5 w-3.5 shrink-0 text-amber-600 dark:text-amber-400"
                aria-hidden="true"
              />
              <span>
                {!feed.sourcesStatus.geminiSearch.ok
                  ? 'Live web scam search is temporarily rate-limited; displaying verified CISA KEV advisories.'
                  : 'CISA KEV feed timed out; displaying live web scam advisories.'}
              </span>
            </div>
          )}

        {error && (
          <div
            className="flex items-center gap-2 rounded-xl bg-red-50 border border-red-200 px-4 py-3 text-sm text-red-700 dark:bg-red-500/10 dark:border-red-500/30 dark:text-red-300"
            role="alert"
          >
            <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{error}</span>
          </div>
        )}

        {loading && !feed ? (
          <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
            {[1, 2, 3, 4, 5, 6].map((n) => (
              <div
                key={n}
                className="h-48 rounded-2xl border border-slate-200 dark:border-slate-800 skeleton-shimmer"
              />
            ))}
          </div>
        ) : filteredItems.length === 0 ? (
          <div className="cv-card rounded-2xl p-8 text-center text-sm text-slate-600 dark:text-slate-400">
            No live advisories match your current filter. Try switching severity or refreshing the feed.
          </div>
        ) : (
          <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
            {filteredItems.map((item) => {
              const refUrl = safeExternalHref(item.referenceUrl);
              const sevPill =
                item.severity === 'critical'
                  ? 'border-red-200 bg-red-50 text-red-700 dark:border-red-500/35 dark:bg-red-500/15 dark:text-red-300'
                  : item.severity === 'high'
                  ? 'border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/35 dark:bg-amber-500/15 dark:text-amber-300'
                  : 'border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent-text)]';

              return (
                <article
                  key={item.id}
                  className="cv-card cv-card-hover rounded-2xl p-5 flex flex-col justify-between gap-4"
                >
                  <div>
                    <div className="flex flex-wrap items-center justify-between gap-2 mb-3">
                      <div className="flex items-center gap-2">
                        <span
                          className={`rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${sevPill}`}
                        >
                          {item.severity}
                        </span>
                        <span className="rounded-full border border-slate-200 bg-slate-50 px-2 py-0.5 text-[10px] font-medium text-slate-700 dark:border-slate-700 dark:bg-[#0B1120] dark:text-slate-300">
                          {item.source}
                        </span>
                      </div>
                      <span className="font-mono text-[11px] tabular-nums text-slate-400 dark:text-slate-500">
                        {item.date}
                      </span>
                    </div>

                    <h2 className="font-display text-sm font-bold text-slate-900 dark:text-slate-100 leading-snug line-clamp-2">
                      {item.title}
                    </h2>
                    <p className="mt-2 text-xs text-slate-600 dark:text-slate-400 leading-relaxed line-clamp-3">
                      {item.summary}
                    </p>
                  </div>

                  <div className="flex items-center justify-between gap-2 pt-3 border-t border-slate-100 dark:border-slate-800">
                    <button
                      type="button"
                      onClick={() =>
                        onTurnIntoQuiz(
                          mapThreatToAwareness(item.category),
                          `${item.title}: ${item.summary}`
                        )
                      }
                      className="inline-flex items-center gap-1.5 rounded-full border border-[var(--accent-border)] bg-[var(--accent-soft)] px-3 py-1.5 text-xs font-medium text-[var(--accent-text)] hover:opacity-90 transition-opacity whitespace-nowrap"
                    >
                      <GraduationCap className="h-3.5 w-3.5" aria-hidden="true" />
                      Turn into Quick Quiz
                    </button>

                    {refUrl && (
                      <a
                        href={refUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="inline-flex items-center gap-1 text-xs font-medium text-slate-500 hover:text-[var(--accent-text)] dark:text-slate-400 transition-colors whitespace-nowrap"
                        aria-label={`Read source for ${item.title}`}
                      >
                        Source
                        <ExternalLink className="h-3 w-3" aria-hidden="true" />
                      </a>
                    )}
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>

      {/* Recent Scan History Table */}
      <section className="space-y-4">
        <div className="flex items-center justify-between gap-4">
          <div className="flex items-center gap-2.5">
            <span className="flex h-8 w-8 items-center justify-center rounded-xl border border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent-text)]">
              <History className="h-4 w-4" aria-hidden="true" />
            </span>
            <h2 className="font-display text-xl font-bold text-slate-900 dark:text-slate-50">
              Recent Scan History
            </h2>
            <span className="rounded-full bg-slate-200/70 px-2 py-0.5 font-mono text-xs tabular-nums text-slate-700 dark:bg-slate-800 dark:text-slate-300">
              {history.length}
            </span>
          </div>

          {history.length > 0 && (
            confirmingClear ? (
              <div className="inline-flex items-center gap-2">
                <span className="text-xs text-slate-500 dark:text-slate-400 hidden sm:inline">
                  Clear all {history.length}?
                </span>
                <button
                  type="button"
                  onClick={() => {
                    onClearHistory();
                    setConfirmingClear(false);
                  }}
                  className="inline-flex items-center gap-1 rounded-full border border-red-300 bg-red-50 px-3 py-1 text-xs font-semibold text-red-700 hover:bg-red-100 dark:border-red-500/40 dark:bg-red-500/15 dark:text-red-300 transition-colors"
                >
                  <Trash2 className="h-3 w-3" aria-hidden="true" />
                  Confirm
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmingClear(false)}
                  className="rounded-full border border-slate-200 bg-white px-3 py-1 text-xs font-medium text-slate-600 hover:bg-slate-50 dark:border-slate-700 dark:bg-transparent dark:text-slate-300 transition-colors"
                >
                  Cancel
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setConfirmingClear(true)}
                className="inline-flex items-center gap-1.5 rounded-full border border-slate-200 bg-white px-3 py-1 text-xs font-medium text-slate-600 hover:border-red-300 hover:text-red-700 dark:border-slate-700 dark:bg-transparent dark:text-slate-400 dark:hover:border-red-500/40 dark:hover:text-red-300 transition-all duration-200"
              >
                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                Clear History
              </button>
            )
          )}
        </div>

        {history.length === 0 ? (
          <div className="cv-card rounded-2xl p-10 text-center">
            <span className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-2xl border border-slate-200 bg-slate-50 text-slate-400 dark:border-slate-800 dark:bg-[#0B1120] dark:text-slate-500">
              <ShieldCheck className="h-6 w-6" aria-hidden="true" />
            </span>
            <p className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
              No scans recorded yet
            </p>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400 max-w-sm mx-auto">
              Run a URL, message, or QR scan from the Threat Scanner to build your timestamped audit history.
            </p>
          </div>
        ) : (
          <div className="cv-card rounded-2xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:border-slate-800 dark:bg-[#0B1120] dark:text-slate-400">
                  <tr>
                    <th className="px-4 py-3">Timestamp</th>
                    <th className="px-4 py-3">Channel</th>
                    <th className="px-4 py-3">Target Preview</th>
                    <th className="px-4 py-3 text-right">Risk Score</th>
                    <th className="px-4 py-3">Verdict</th>
                    <th className="px-4 py-3 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                  {history.map((item) => {
                    const dt = new Date(item.scannedAt);
                    const tone =
                      item.verdict === 'HIGH RISK'
                        ? 'border-red-200 bg-red-50 text-red-700 dark:border-red-500/35 dark:bg-red-500/15 dark:text-red-300'
                        : item.verdict === 'SUSPICIOUS'
                        ? 'border-amber-200 bg-amber-50 text-amber-800 dark:border-amber-500/35 dark:bg-amber-500/15 dark:text-amber-300'
                        : 'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/35 dark:bg-emerald-500/15 dark:text-emerald-300';

                    return (
                      <tr
                        key={item.id}
                        className="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors duration-150"
                      >
                        <td className="px-4 py-3 font-mono text-xs tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                          {dt.toLocaleString(undefined, {
                            month: 'short',
                            day: '2-digit',
                            hour: '2-digit',
                            minute: '2-digit',
                          })}
                        </td>
                        <td className="px-4 py-3 text-xs capitalize text-slate-700 dark:text-slate-300 whitespace-nowrap">
                          {item.channel === 'image'
                            ? item.qrDecoded
                              ? 'QR Code'
                              : 'Screenshot'
                            : item.channel}
                        </td>
                        <td className="px-4 py-3 font-mono text-xs text-slate-900 dark:text-slate-100 max-w-xs truncate">
                          {item.inputPreview}
                        </td>
                        <td className="px-4 py-3 text-right whitespace-nowrap">
                          <span
                            className={`inline-flex items-center rounded-full border px-2.5 py-0.5 font-mono text-xs font-bold tabular-nums ${tone}`}
                          >
                            {item.riskScore}/100
                          </span>
                        </td>
                        <td className="px-4 py-3 whitespace-nowrap">
                          <span
                            className={`inline-flex items-center rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-semibold tracking-wider ${tone}`}
                          >
                            {item.verdict}
                          </span>
                        </td>
                        <td className="px-4 py-3 text-right whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => onReopenReport(item)}
                            className="rounded-full border border-[var(--accent-border)] bg-[var(--accent-soft)] px-3 py-1 text-xs font-semibold text-[var(--accent-text)] hover:opacity-90 transition-opacity"
                          >
                            Open Report
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        )}
      </section>
    </div>
  );
}
