import { useEffect, useState } from 'react';
import { ShieldAlert, ShieldCheck, ShieldQuestion } from 'lucide-react';
import { useTheme } from '../contexts/ThemeContext';
import type { Verdict } from '../types';

interface RiskGaugeProps {
  score: number;
  verdict: Verdict;
  confidence: number;
}

export function RiskGauge({ score, verdict, confidence }: RiskGaugeProps) {
  const { mode } = useTheme();
  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const [animatedScore, setAnimatedScore] = useState(0);

  useEffect(() => {
    const raf = window.requestAnimationFrame(() => {
      setAnimatedScore(clamped);
    });
    return () => window.cancelAnimationFrame(raf);
  }, [clamped]);

  const radius = 82;
  const circumference = Math.PI * radius;
  const dashOffset = circumference - (animatedScore / 100) * circumference;

  const isDark = mode === 'dark';

  const palette =
    verdict === 'HIGH RISK'
      ? {
          stroke: isDark ? '#EF4444' : '#DC2626',
          track: isDark ? 'rgba(239, 68, 68, 0.16)' : '#FEE2E2',
          pill: 'bg-red-50 border-red-200 text-red-700 dark:bg-red-500/12 dark:border-red-500/35 dark:text-red-300',
          border: 'border-red-200/80 dark:border-red-500/25',
          Icon: ShieldAlert,
        }
      : verdict === 'SUSPICIOUS'
      ? {
          stroke: isDark ? '#F59E0B' : '#D97706',
          track: isDark ? 'rgba(245, 158, 11, 0.16)' : '#FEF3C7',
          pill: 'bg-amber-50 border-amber-200 text-amber-700 dark:bg-amber-500/12 dark:border-amber-500/35 dark:text-amber-300',
          border: 'border-amber-200/80 dark:border-amber-500/25',
          Icon: ShieldQuestion,
        }
      : {
          stroke: isDark ? '#10B981' : '#059669',
          track: isDark ? 'rgba(16, 185, 129, 0.16)' : '#D1FAE5',
          pill: 'bg-emerald-50 border-emerald-200 text-emerald-700 dark:bg-emerald-500/12 dark:border-emerald-500/35 dark:text-emerald-300',
          border: 'border-emerald-200/80 dark:border-emerald-500/25',
          Icon: ShieldCheck,
        };

  const StatusIcon = palette.Icon;

  return (
    <div
      className={`cv-card flex flex-col items-center justify-center rounded-2xl p-6 transition-colors duration-200 ${palette.border}`}
      role="region"
      aria-label={`Risk score ${clamped} out of 100, verdict ${verdict}`}
    >
      <span className="text-[11px] font-semibold uppercase tracking-wider text-[#64748B] dark:text-[#94A3B8] mb-2">
        Threat Risk Index
      </span>

      <div className="relative w-56 h-38">
        <svg
          viewBox="0 0 200 144"
          className="w-full h-full overflow-visible"
          aria-hidden="true"
        >
          {/* Background track arc */}
          <path
            d="M 18 116 A 82 82 0 0 1 182 116"
            fill="none"
            stroke={palette.track}
            strokeWidth="13"
            strokeLinecap="round"
          />

          {/* Animated value arc */}
          <path
            d="M 18 116 A 82 82 0 0 1 182 116"
            fill="none"
            stroke={palette.stroke}
            strokeWidth="13"
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={dashOffset}
            style={{
              transition: 'stroke-dashoffset 750ms cubic-bezier(0.16, 1, 0.3, 1), stroke 200ms ease',
            }}
          />

          <text
            x="18"
            y="139"
            textAnchor="middle"
            className="fill-[#94A3B8] dark:fill-[#64748B] text-[10px] font-mono tabular-nums"
          >
            0
          </text>
          <text
            x="100"
            y="12"
            textAnchor="middle"
            className="fill-[#94A3B8] dark:fill-[#64748B] text-[10px] font-mono tabular-nums"
          >
            50
          </text>
          <text
            x="182"
            y="139"
            textAnchor="middle"
            className="fill-[#94A3B8] dark:fill-[#64748B] text-[10px] font-mono tabular-nums"
          >
            100
          </text>
        </svg>

        <div className="absolute inset-x-0 bottom-7 flex flex-col items-center">
          <span className="font-mono text-5xl font-bold tabular-nums tracking-tight text-[#0F172A] dark:text-[#F8FAFC] leading-none">
            {clamped}
          </span>
          <span className="mt-1 font-mono text-[11px] font-medium text-[#64748B] dark:text-[#94A3B8]">
            / 100
          </span>
        </div>
      </div>

      <span
        className={`mt-4 inline-flex items-center gap-1.5 rounded-full border px-3.5 py-1 font-mono text-xs font-bold tracking-wider ${palette.pill}`}
      >
        <StatusIcon className="h-3.5 w-3.5" aria-hidden="true" />
        {verdict}
      </span>

      <p className="mt-2.5 font-mono text-[11px] tabular-nums text-[#64748B] dark:text-[#64748B]">
        Confidence {confidence}% · Hybrid Engine
      </p>
    </div>
  );
}
