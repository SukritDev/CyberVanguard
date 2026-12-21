import { useEffect, useRef, useState } from 'react';
import { Check, Info, Moon, Palette, ShieldCheck, Sun } from 'lucide-react';
import { ACCENT_THEMES, useTheme } from '../contexts/ThemeContext';

export type ActiveTab = 'scanner' | 'report' | 'awareness' | 'feed';

interface LiveClockHeaderProps {
  activeTab: ActiveTab;
  onTabChange: (tab: ActiveTab) => void;
  hasReport: boolean;
  historyCount: number;
  onOpenAbout: () => void;
}

export function LiveClockHeader({
  activeTab,
  onTabChange,
  hasReport,
  historyCount,
  onOpenAbout,
}: LiveClockHeaderProps) {
  const { mode, accent, activeTheme, setMode, toggleMode, setAccent } = useTheme();
  const [now, setNow] = useState<Date>(() => new Date());
  const [pickerOpen, setPickerOpen] = useState(false);
  const pickerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    const id = window.setInterval(() => setNow(new Date()), 1000);
    return () => window.clearInterval(id);
  }, []);

  // Close theme picker on click-outside or Escape
  useEffect(() => {
    if (!pickerOpen) return;
    const handlePointerDown = (e: MouseEvent) => {
      if (pickerRef.current && !pickerRef.current.contains(e.target as Node)) {
        setPickerOpen(false);
      }
    };
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setPickerOpen(false);
      }
    };
    document.addEventListener('mousedown', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [pickerOpen]);

  const localTime = now.toLocaleTimeString(undefined, {
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
  const utcTime = now.toISOString().slice(11, 19);

  const navItems: Array<{ id: ActiveTab; label: string; badge?: number; hidden?: boolean }> = [
    { id: 'scanner', label: 'Threat Scanner' },
    { id: 'report', label: 'Red-Flag Report', hidden: !hasReport },
    { id: 'awareness', label: 'Awareness Hub' },
    { id: 'feed', label: 'Feed & History', badge: historyCount > 0 ? historyCount : undefined },
  ];

  const activeSwatchColor = mode === 'dark' ? activeTheme.darkSwatch : activeTheme.lightSwatch;

  return (
    <header className="sticky top-0 z-50 border-b border-slate-200/80 bg-white/85 dark:border-slate-800/80 dark:bg-[#0B1120]/85 backdrop-blur-xl transition-colors duration-200 no-print">
      <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
        <div className="flex h-16 items-center justify-between gap-3">
          {/* Left: Shield icon tile tinted with --accent + bold wordmark + subtle LIVE emerald badge */}
          <button
            type="button"
            onClick={() => onTabChange('scanner')}
            className="flex items-center gap-2.5 text-left whitespace-nowrap shrink-0 group focus-visible:outline-[var(--accent)]"
            aria-label="CyberVanguard Home"
          >
            <span
              className="flex h-9 w-9 items-center justify-center rounded-xl transition-transform duration-200 group-hover:scale-[1.03]"
              style={{
                backgroundColor: 'var(--accent)',
                color: 'var(--accent-fg)',
                boxShadow: '0 4px 14px -4px var(--accent-ring)',
              }}
            >
              <ShieldCheck className="h-5 w-5" aria-hidden="true" />
            </span>
            <span className="flex items-center gap-2">
              <span className="font-display text-base sm:text-lg font-extrabold tracking-tight text-[#0F172A] dark:text-[#F8FAFC]">
                CyberVanguard
              </span>
              <span className="hidden sm:inline-flex items-center gap-1 rounded-full border border-emerald-200 bg-emerald-50 px-2 py-0.5 font-mono text-[10px] font-semibold tracking-wider text-emerald-700 dark:border-emerald-500/30 dark:bg-emerald-500/12 dark:text-emerald-300">
                <span
                  className="inline-block h-1.5 w-1.5 rounded-full bg-emerald-500 dark:bg-emerald-400 live-dot-pulse"
                  aria-hidden="true"
                />
                LIVE
              </span>
            </span>
          </button>

          {/* Center: Clean segmented pill tabs */}
          <nav
            aria-label="Primary navigation"
            className="hidden md:flex items-center gap-1 rounded-full border border-slate-200 bg-slate-100/90 p-1 dark:border-slate-800 dark:bg-[#070B14]/80 transition-colors duration-200"
          >
            {navItems
              .filter((item) => !item.hidden)
              .map((item) => {
                const isActive = activeTab === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => onTabChange(item.id)}
                    className={`rounded-full px-3.5 py-1.5 text-xs lg:text-sm font-medium whitespace-nowrap shrink-0 transition-all duration-200 ${
                      isActive
                        ? 'bg-white text-[var(--accent-text)] shadow-sm dark:bg-slate-800 dark:text-[var(--accent-text)] dark:shadow-none'
                        : 'text-[#64748B] hover:text-[#0F172A] dark:text-[#94A3B8] dark:hover:text-[#F8FAFC]'
                    }`}
                    aria-current={isActive ? 'page' : undefined}
                  >
                    {item.label}
                    {typeof item.badge === 'number' && (
                      <span
                        className={`ml-1.5 inline-flex items-center justify-center rounded-full px-1.5 py-0.5 font-mono text-[10px] font-semibold tabular-nums leading-none ${
                          isActive
                            ? 'bg-[var(--accent-soft)] text-[var(--accent-text)]'
                            : 'bg-slate-200/80 text-slate-600 dark:bg-slate-800 dark:text-slate-300'
                        }`}
                      >
                        {item.badge}
                      </span>
                    )}
                  </button>
                );
              })}
          </nav>

          {/* Right Utility Cluster: Live Clock + Theme Picker + Mode Toggle */}
          <div className="flex items-center gap-2 shrink-0">
            <div
              className="hidden sm:flex items-center gap-2 rounded-full border border-slate-200 bg-slate-50/90 px-3 py-1.5 font-mono text-[11px] tabular-nums text-[#334155] dark:border-slate-800 dark:bg-[#0F172A] dark:text-[#CBD5E1] whitespace-nowrap transition-colors duration-200"
              title="Live local and UTC time"
            >
              <span
                className="inline-block h-1.5 w-1.5 rounded-full bg-emerald-500 dark:bg-emerald-400 live-dot-pulse shrink-0"
                aria-hidden="true"
              />
              <span className="font-medium text-[#0F172A] dark:text-[#F8FAFC]">{localTime}</span>
              <span className="hidden xl:inline text-slate-300 dark:text-slate-700" aria-hidden="true">
                ·
              </span>
              <span className="hidden xl:inline text-[#64748B] dark:text-[#94A3B8]">
                {utcTime} UTC
              </span>
            </div>

            {/* Theme Picker Popover Button */}
            <div ref={pickerRef} className="relative">
              <button
                type="button"
                onClick={() => setPickerOpen((prev) => !prev)}
                aria-expanded={pickerOpen}
                aria-haspopup="true"
                aria-label="Choose app color theme"
                title={`Theme: ${activeTheme.name}`}
                className="inline-flex h-9 items-center gap-1.5 rounded-full border border-slate-200 bg-white px-2.5 text-xs font-medium text-[#334155] shadow-xs hover:border-slate-300 hover:bg-slate-50 dark:border-slate-700/80 dark:bg-slate-900 dark:text-[#CBD5E1] dark:hover:border-slate-600 dark:hover:bg-slate-800 transition-all duration-200"
              >
                <Palette className="h-4 w-4 text-[#64748B] dark:text-[#94A3B8]" aria-hidden="true" />
                <span
                  className="h-3 w-3 rounded-full ring-1 ring-black/10 dark:ring-white/20 shrink-0"
                  style={{ backgroundColor: activeSwatchColor }}
                  aria-hidden="true"
                />
              </button>

              {pickerOpen && (
                <div
                  role="dialog"
                  aria-label="Appearance and theme settings"
                  className="absolute right-0 mt-2 w-72 rounded-2xl border border-slate-200 bg-white p-3 shadow-xl shadow-slate-900/10 dark:border-slate-700/80 dark:bg-[#0F172A] dark:shadow-black/50 animate-result-enter z-50"
                >
                  {/* Quick Light / Dark segmented toggle */}
                  <div className="mb-3">
                    <p className="mb-1.5 px-1 text-[11px] font-semibold uppercase tracking-wider text-[#64748B] dark:text-[#94A3B8]">
                      Appearance
                    </p>
                    <div className="grid grid-cols-2 gap-1 rounded-xl border border-slate-200 bg-slate-100 p-1 dark:border-slate-800 dark:bg-[#070B14]">
                      <button
                        type="button"
                        onClick={() => setMode('light')}
                        className={`inline-flex items-center justify-center gap-1.5 rounded-lg py-1.5 text-xs font-semibold transition-all duration-150 ${
                          mode === 'light'
                            ? 'bg-white text-[#0F172A] shadow-sm'
                            : 'text-[#64748B] hover:text-[#0F172A] dark:text-[#94A3B8] dark:hover:text-[#F8FAFC]'
                        }`}
                      >
                        <Sun className="h-3.5 w-3.5" aria-hidden="true" />
                        Light
                      </button>
                      <button
                        type="button"
                        onClick={() => setMode('dark')}
                        className={`inline-flex items-center justify-center gap-1.5 rounded-lg py-1.5 text-xs font-semibold transition-all duration-150 ${
                          mode === 'dark'
                            ? 'bg-slate-800 text-[#F8FAFC] shadow-sm'
                            : 'text-[#64748B] hover:text-[#0F172A] dark:text-[#94A3B8] dark:hover:text-[#F8FAFC]'
                        }`}
                      >
                        <Moon className="h-3.5 w-3.5" aria-hidden="true" />
                        Dark
                      </button>
                    </div>
                  </div>

                  {/* 5 Curated Accent Swatches */}
                  <div className="border-t border-slate-100 pt-2.5 dark:border-slate-800">
                    <p className="mb-1.5 px-1 text-[11px] font-semibold uppercase tracking-wider text-[#64748B] dark:text-[#94A3B8]">
                      Accent Theme
                    </p>
                    <div className="space-y-1">
                      {ACCENT_THEMES.map((item) => {
                        const selected = item.id === accent;
                        const primaryDot = mode === 'dark' ? item.darkSwatch : item.lightSwatch;
                        return (
                          <button
                            key={item.id}
                            type="button"
                            onClick={() => setAccent(item.id)}
                            className={`flex w-full items-center justify-between gap-3 rounded-xl px-2.5 py-2 text-left transition-all duration-150 ${
                              selected
                                ? 'bg-[var(--accent-soft)] ring-1 ring-[var(--accent-border)]'
                                : 'hover:bg-slate-50 dark:hover:bg-slate-800/60'
                            }`}
                          >
                            <div className="flex items-center gap-2.5 min-w-0">
                              <span className="flex items-center -space-x-1 shrink-0" aria-hidden="true">
                                <span
                                  className="h-4 w-4 rounded-full ring-2 ring-white dark:ring-[#0F172A]"
                                  style={{ backgroundColor: primaryDot }}
                                />
                                <span
                                  className="h-3.5 w-3.5 rounded-full ring-2 ring-white dark:ring-[#0F172A]"
                                  style={{ backgroundColor: item.secondarySwatch }}
                                />
                              </span>
                              <div className="min-w-0">
                                <p className="text-xs font-semibold text-[#0F172A] dark:text-[#F8FAFC] truncate">
                                  {item.name}
                                </p>
                                <p className="text-[11px] text-[#64748B] dark:text-[#94A3B8] truncate">
                                  {item.mood}
                                </p>
                              </div>
                            </div>
                            {selected && (
                              <Check
                                className="h-4 w-4 shrink-0 text-[var(--accent-text)]"
                                aria-hidden="true"
                              />
                            )}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                </div>
              )}
            </div>

            {/* Standalone Light / Dark Mode Toggle */}
            <button
              type="button"
              onClick={toggleMode}
              aria-label={mode === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
              title={mode === 'dark' ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
              className="inline-flex h-9 w-9 items-center justify-center rounded-full border border-slate-200 bg-white text-[#334155] shadow-xs hover:border-slate-300 hover:bg-slate-50 dark:border-slate-700/80 dark:bg-slate-900 dark:text-[#CBD5E1] dark:hover:border-slate-600 dark:hover:bg-slate-800 transition-all duration-200"
            >
              {mode === 'dark' ? (
                <Sun className="h-4 w-4 text-amber-400" aria-hidden="true" />
              ) : (
                <Moon className="h-4 w-4 text-slate-600" aria-hidden="true" />
              )}
            </button>

            {/* About / Architecture Info Button */}
            <button
              type="button"
              onClick={onOpenAbout}
              aria-label="About CyberVanguard architecture"
              title="About & Architecture"
              className="inline-flex h-9 w-9 items-center justify-center rounded-full border border-slate-200 bg-white text-slate-600 shadow-xs hover:border-[var(--accent-border)] hover:text-[var(--accent-text)] hover:bg-[var(--accent-soft)] dark:border-slate-700/80 dark:bg-slate-900 dark:text-slate-300 dark:hover:border-[var(--accent-border)] transition-all duration-200"
            >
              <Info className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        </div>

        {/* Compact Mobile Segmented Tab Strip */}
        <nav
          aria-label="Mobile navigation"
          className="flex md:hidden items-center gap-1 pb-2.5 overflow-x-auto no-scrollbar"
        >
          {navItems
            .filter((item) => !item.hidden)
            .map((item) => {
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onTabChange(item.id)}
                  className={`rounded-full px-3 py-1 text-xs font-medium whitespace-nowrap shrink-0 transition-all duration-200 ${
                    isActive
                      ? 'bg-[var(--accent-soft)] text-[var(--accent-text)] border border-[var(--accent-border)]'
                      : 'text-[#64748B] border border-transparent hover:text-[#0F172A] dark:text-[#94A3B8] dark:hover:text-[#F8FAFC]'
                  }`}
                  aria-current={isActive ? 'page' : undefined}
                >
                  {item.label}
                  {typeof item.badge === 'number' ? ` (${item.badge})` : ''}
                </button>
              );
            })}
        </nav>
      </div>
    </header>
  );
}
