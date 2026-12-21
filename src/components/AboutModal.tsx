import { useEffect } from 'react';
import {
  Cpu,
  Layers,
  Lock,
  Network,
  ShieldCheck,
  Sparkles,
  Users,
  X,
} from 'lucide-react';

interface AboutModalProps {
  open: boolean;
  onClose: () => void;
}

const PIPELINE_STAGES = [
  {
    step: '01',
    title: 'Multi-Channel Input Capture',
    desc: 'Inspects URLs, SMS/WhatsApp/email text, and QR/screenshot images with local client-side jsQR decoding before server submission.',
    Icon: Layers,
  },
  {
    step: '02',
    title: 'Parallel Network Forensics',
    desc: 'Runs live DNS resolution, TLS certificate inspection, IANA/NIXI RDAP domain-age lookup, manual 8-hop redirect tracing, and lexical heuristics.',
    Icon: Network,
  },
  {
    step: '03',
    title: 'Grounded Threat Intelligence',
    desc: 'Cross-checks findings with Gemini Flash + Google Search grounding to surface real advisories and clickable source citations.',
    Icon: Sparkles,
  },
  {
    step: '04',
    title: 'Hybrid Scoring & Explainability',
    desc: 'Blends deterministic telemetry with AI reasoning into a 0–100 risk score, interactive phrase highlights, EN/HI/BN translation, and quiz training.',
    Icon: Cpu,
  },
];

export function AboutModal({ open, onClose }: AboutModalProps) {
  useEffect(() => {
    if (!open) return;
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', handleKey);
    return () => document.removeEventListener('keydown', handleKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-[100] flex items-center justify-center p-4 bg-slate-900/50 dark:bg-black/70 backdrop-blur-sm animate-result-enter no-print"
      role="dialog"
      aria-modal="true"
      aria-labelledby="about-modal-title"
      onClick={onClose}
    >
      <div
        className="w-full max-w-2xl max-h-[88vh] overflow-y-auto rounded-2xl border border-slate-200 bg-white shadow-2xl shadow-slate-900/20 dark:border-slate-700/80 dark:bg-[#0F172A] dark:shadow-black/60"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Header */}
        <div className="sticky top-0 z-10 flex items-center justify-between gap-3 border-b border-slate-200 bg-white/95 px-6 py-4 backdrop-blur-md dark:border-slate-800 dark:bg-[#0F172A]/95">
          <div className="flex items-center gap-3 min-w-0">
            <span
              className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl"
              style={{
                backgroundColor: 'var(--accent)',
                color: 'var(--accent-fg)',
              }}
            >
              <ShieldCheck className="h-5 w-5" aria-hidden="true" />
            </span>
            <div className="min-w-0">
              <h2
                id="about-modal-title"
                className="font-display text-base sm:text-lg font-extrabold tracking-tight text-slate-900 dark:text-slate-50 truncate"
              >
                About CyberVanguard Architecture
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 truncate">
                THE CODE VIBES HACKATHON 2.0 · Cybersecurity Track
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Close architecture modal"
            className="rounded-full p-2 text-slate-500 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100 transition-colors"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        {/* Body */}
        <div className="p-6 space-y-6">
          <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed">
            CyberVanguard pairs real-time server network forensics with grounded AI threat analysis to turn suspicious links, SMS/WhatsApp lures, and QR codes into plain-language verdicts and hands-on awareness training.
          </p>

          {/* 4-Stage Pipeline */}
          <div>
            <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-3">
              4-Stage Inspection Pipeline
            </h3>
            <div className="grid gap-3 sm:grid-cols-2">
              {PIPELINE_STAGES.map(({ step, title, desc, Icon }) => (
                <div
                  key={step}
                  className="rounded-xl border border-slate-200 bg-slate-50 p-3.5 dark:border-slate-800 dark:bg-[#0B1120]"
                >
                  <div className="flex items-center gap-2 mb-1.5">
                    <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent-text)]">
                      <Icon className="h-3.5 w-3.5" aria-hidden="true" />
                    </span>
                    <span className="font-mono text-[10px] font-bold text-[var(--accent-text)]">
                      {step}
                    </span>
                    <span className="font-display text-xs font-bold text-slate-900 dark:text-slate-100 truncate">
                      {title}
                    </span>
                  </div>
                  <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                    {desc}
                  </p>
                </div>
              ))}
            </div>
          </div>

          {/* Multi-Tier Fallback & SSRF Security */}
          <div className="grid gap-3 sm:grid-cols-2">
            <div className="rounded-xl border border-amber-200 bg-amber-50/70 p-4 dark:border-amber-500/30 dark:bg-amber-500/10">
              <h3 className="font-display text-xs font-bold text-amber-900 dark:text-amber-200 mb-2">
                Three-Tier Reliability Fallback
              </h3>
              <ol className="space-y-1.5 text-xs text-amber-900/90 dark:text-amber-100/90 list-decimal list-inside">
                <li>Gemini Flash with Google Search grounding (18s)</li>
                <li>Fast direct AI + live server telemetry (12s)</li>
                <li>Deterministic local lexical &amp; OTP/scam heuristics</li>
              </ol>
            </div>

            <div className="rounded-xl border border-emerald-200 bg-emerald-50/70 p-4 dark:border-emerald-500/30 dark:bg-emerald-500/10">
              <div className="flex items-center gap-1.5 mb-2">
                <Lock className="h-3.5 w-3.5 text-emerald-700 dark:text-emerald-400" aria-hidden="true" />
                <h3 className="font-display text-xs font-bold text-emerald-900 dark:text-emerald-200">
                  Security &amp; SSRF Hardening
                </h3>
              </div>
              <ul className="space-y-1.5 text-xs text-emerald-900/90 dark:text-emerald-100/90 list-disc list-inside">
                <li>Blocks private, loopback, link-local &amp; metadata IPs</li>
                <li>Manual redirect loop (max 8 hops, zero JS execution)</li>
                <li>Server-side API keys &amp; HTML-escaped report exports</li>
              </ul>
            </div>
          </div>

          {/* Team Credit */}
          <div className="rounded-xl border border-[var(--accent-border)] bg-[var(--accent-soft)] p-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div className="flex items-center gap-3">
              <span className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl bg-white text-[var(--accent-text)] shadow-xs dark:bg-[#0F172A]">
                <Users className="h-4 w-4" aria-hidden="true" />
              </span>
              <div>
                <p className="font-display text-sm font-bold text-slate-900 dark:text-slate-100">
                  Team: The Innovengers
                </p>
                <p className="text-xs text-slate-600 dark:text-slate-300">
                  Sohini Rudra • Sudipta Mondal • Sukrit Sarkar
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={onClose}
              className="cv-accent-btn rounded-xl px-4 py-2 text-xs font-semibold whitespace-nowrap self-start sm:self-center"
            >
              Back to App
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
