import { useEffect, useRef, useState } from 'react';
import {
  Activity,
  AlertCircle,
  ArrowRight,
  CalendarClock,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Globe,
  GraduationCap,
  Link2,
  Loader2,
  Lock,
  MessageSquareWarning,
  Network,
  QrCode,
  RotateCcw,
  Route,
  ScanLine,
  ShieldAlert,
  Sparkles,
  Target,
  Upload,
  X,
} from 'lucide-react';
import { decodeQrFromImageFile, readFileAsDataUrl } from '../utils/qrDecode';
import { fetchWithTimeout } from '../utils/fetchWithTimeout';
import { formatDomainAge } from '../lib/security';
import { computeMessageForensics } from '../lib/messageHeuristics';
import type {
  AwarenessCategory,
  ScanChannel,
  ScanReport,
  TranslatedContent,
} from '../types';
import { RiskGauge } from './RiskGauge';
import { RedFlagReport } from './RedFlagReport';

interface ScannerViewProps {
  currentReport: ScanReport | null;
  onScanComplete: (report: ScanReport) => void;
  onResetReport?: () => void;
  onSaveTranslation: (reportId: string, translation: TranslatedContent) => void;
  onPracticeThreat: (category: AwarenessCategory, context: string) => void;
}

const PIPELINE_STEPS = [
  { id: 'capture', label: 'Input Capture' },
  { id: 'telemetry', label: 'Network Forensics' },
  { id: 'intel', label: 'AI + Search Grounding' },
  { id: 'scoring', label: 'Risk Scoring' },
];

const SAMPLE_URLS = [
  {
    label: 'Legitimate: google.com',
    value: 'https://www.google.com',
    tone: 'safe' as const,
  },
  {
    label: 'Legitimate: npci.org.in',
    value: 'https://www.npci.org.in',
    tone: 'safe' as const,
  },
  {
    label: 'Lookalike: sbi-kyc-verify',
    value: 'http://sbi-kyc-verify-login.xyz/update-otp?ref=urgent',
    tone: 'risky' as const,
  },
];

const SAMPLE_MESSAGES = [
  {
    label: 'Fake KYC / UPI SMS',
    value:
      'URGENT: Dear customer, your SBI YONO account will be BLOCKED today due to incomplete KYC. Update immediately at http://sbi-kyc-verify-login.xyz/update-otp or call 9800001122 to avoid suspension. Never share OTP after submitting.',
    tone: 'warn' as const,
  },
  {
    label: 'Fake Job Task Scam',
    value:
      'Congratulations! You are shortlisted for a Work From Home part-time Google Maps review job. Earn Rs. 3,000–8,000 daily with 1 hour work. Join our Telegram group immediately and send Rs. 500 refundable registration fee via UPI to confirm your slot.',
    tone: 'risky' as const,
  },
  {
    label: 'Legitimate Bank Alert',
    value:
      'Your monthly e-statement for account ending XXXX is now ready. Please log in only through the official mobile app or website to view it. We never ask for OTP, PIN, or CVV over SMS or phone calls.',
    tone: 'safe' as const,
  },
];

export function ScannerView({
  currentReport,
  onScanComplete,
  onResetReport,
  onSaveTranslation,
  onPracticeThreat,
}: ScannerViewProps) {
  const [channel, setChannel] = useState<ScanChannel>('url');
  const [urlInput, setUrlInput] = useState('');
  const [messageInput, setMessageInput] = useState('');
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [imagePreviewUrl, setImagePreviewUrl] = useState<string | null>(null);
  const [decodedQrPayload, setDecodedQrPayload] = useState<string | null>(null);
  const [decodingQr, setDecodingQr] = useState(false);
  const [isDragging, setIsDragging] = useState(false);

  const [scanning, setScanning] = useState(false);
  const [activeStepIdx, setActiveStepIdx] = useState(-1);
  const [error, setError] = useState<string | null>(null);
  const [showTechDetails, setShowTechDetails] = useState(false);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const reportAnchorRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!scanning) {
      setActiveStepIdx(-1);
      return;
    }
    setActiveStepIdx(0);
    const t1 = window.setTimeout(() => setActiveStepIdx(1), 500);
    const t2 = window.setTimeout(() => setActiveStepIdx(2), 1600);
    const t3 = window.setTimeout(() => setActiveStepIdx(3), 4000);
    return () => {
      window.clearTimeout(t1);
      window.clearTimeout(t2);
      window.clearTimeout(t3);
    };
  }, [scanning]);

  const handleFileChosen = async (file: File | null) => {
    setError(null);
    setDecodedQrPayload(null);
    if (!file) {
      setSelectedFile(null);
      setImagePreviewUrl(null);
      return;
    }
    if (!['image/png', 'image/jpeg', 'image/webp', 'image/gif'].includes(file.type)) {
      setError('Please upload a PNG, JPEG, WebP, or GIF image.');
      return;
    }
    if (file.size > 6 * 1024 * 1024) {
      setError('Image exceeds the 6 MB upload limit.');
      return;
    }

    setSelectedFile(file);
    try {
      const preview = await readFileAsDataUrl(file);
      setImagePreviewUrl(preview);
    } catch {
      setError('Could not preview the selected image.');
      return;
    }

    setDecodingQr(true);
    const qrText = await decodeQrFromImageFile(file);
    setDecodedQrPayload(qrText);
    setDecodingQr(false);
  };

  const executeScan = async (overrideUrl?: string, overrideMessage?: string) => {
    setError(null);
    const activeChannel =
      overrideUrl !== undefined ? 'url' : overrideMessage !== undefined ? 'message' : channel;

    if (activeChannel === 'url') {
      const target = (overrideUrl ?? urlInput).trim();
      if (!target) {
        setError('Enter a web link or pick a sample URL to scan.');
        return;
      }
      setScanning(true);
      try {
        const resp = await fetchWithTimeout(
          '/api/scan/url',
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url: target }),
          },
          45000
        );
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.error || 'URL scan failed.');
        onScanComplete(data as ScanReport);
        window.setTimeout(() => {
          reportAnchorRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }, 120);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to complete URL scan.');
      } finally {
        setScanning(false);
      }
      return;
    }

    if (activeChannel === 'message') {
      const target = (overrideMessage ?? messageInput).trim();
      if (target.length < 5) {
        setError('Paste a suspicious SMS, WhatsApp message, or email to scan.');
        return;
      }
      setScanning(true);
      try {
        const resp = await fetchWithTimeout(
          '/api/scan/message',
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ text: target }),
          },
          45000
        );
        const data = await resp.json();
        if (!resp.ok) throw new Error(data.error || 'Message scan failed.');
        onScanComplete(data as ScanReport);
        window.setTimeout(() => {
          reportAnchorRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }, 120);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Unable to analyze message.');
      } finally {
        setScanning(false);
      }
      return;
    }

    if (!selectedFile || !imagePreviewUrl) {
      setError('Upload a QR code image or scam screenshot first.');
      return;
    }
    setScanning(true);
    try {
      const resp = await fetchWithTimeout(
        '/api/scan/image',
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            imageBase64: imagePreviewUrl,
            mimeType: selectedFile.type,
            qrPayload: decodedQrPayload,
          }),
        },
        45000
      );
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || 'Image scan failed.');
      onScanComplete(data as ScanReport);
      window.setTimeout(() => {
        reportAnchorRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }, 120);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to inspect image.');
    } finally {
      setScanning(false);
    }
  };

  const handleCtrlEnter = (e: React.KeyboardEvent) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter' && !scanning) {
      e.preventDefault();
      executeScan();
    }
  };

  const handleResetScan = () => {
    setUrlInput('');
    setMessageInput('');
    setSelectedFile(null);
    setImagePreviewUrl(null);
    setDecodedQrPayload(null);
    setError(null);
    setShowTechDetails(false);
    onResetReport?.();
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const telemetry = currentReport?.telemetry ?? null;
  const forensics =
    currentReport && !telemetry
      ? currentReport.messageForensics ?? computeMessageForensics(currentReport.analyzedText)
      : null;

  const formattedScanTime = currentReport
    ? new Date(currentReport.scannedAt).toLocaleTimeString(undefined, {
        hour12: false,
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      })
    : '';

  return (
    <div className="space-y-8">
      {/* Compact Above-the-Fold Hero + Enterprise Scanner Card */}
      <section className="space-y-5 pt-2 sm:pt-4">
        <div className="text-center max-w-3xl mx-auto px-1">
          <div className="inline-flex items-center gap-1.5 rounded-full border border-[var(--accent-border)] bg-[var(--accent-soft)] px-3 py-1 text-[11px] font-semibold tracking-wide text-[var(--accent-text)] mb-3.5">
            <Sparkles className="h-3 w-3" aria-hidden="true" />
            Real-Time Threat Detection &amp; Awareness
          </div>
          <h1 className="font-display text-3xl sm:text-4xl lg:text-[2.75rem] font-extrabold tracking-tight leading-[1.1] text-slate-900 dark:text-slate-50 [text-wrap:balance]">
            Verify Any{' '}
            <span className="text-[var(--accent-text)]">Link, Message, or QR</span>{' '}
            Before You Click
          </h1>
          <p className="mt-2.5 text-sm sm:text-base text-slate-600 dark:text-slate-400 leading-relaxed">
            Live DNS, TLS, RDAP domain-age, and redirect telemetry paired with grounded web threat intelligence.
          </p>
        </div>

        {/* Main Adaptive Scanner Card */}
        <div className="cv-card cv-scanner-card rounded-2xl overflow-hidden transition-all duration-200">
          <div className="p-5 sm:p-6 lg:p-7">
            {/* Pill-Style Segmented Mode Switcher */}
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
              <div
                className="flex max-w-full items-center gap-1 overflow-x-auto no-scrollbar rounded-full border border-slate-200 bg-slate-100 p-1 dark:border-slate-800 dark:bg-[#070B14] sm:inline-flex"
                role="tablist"
                aria-label="Scanner input channel"
              >
                {(
                  [
                    { id: 'url', label: 'URL Scanner', Icon: Link2 },
                    { id: 'message', label: 'Message / SMS / Email', Icon: MessageSquareWarning },
                    { id: 'image', label: 'QR Code / Screenshot', Icon: QrCode },
                  ] as const
                ).map(({ id, label, Icon }) => {
                  const active = channel === id;
                  return (
                    <button
                      key={id}
                      type="button"
                      role="tab"
                      aria-selected={active}
                      onClick={() => {
                        setChannel(id);
                        setError(null);
                      }}
                      className={`inline-flex items-center gap-2 rounded-full px-3.5 py-2 text-xs sm:text-sm font-medium whitespace-nowrap transition-all duration-200 ${
                        active
                          ? 'bg-white text-[var(--accent-text)] shadow-sm dark:bg-slate-800/90'
                          : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
                      }`}
                    >
                      <Icon className="h-3.5 w-3.5 sm:h-4 sm:w-4" aria-hidden="true" />
                      {label}
                    </button>
                  );
                })}
              </div>

              <span className="hidden md:inline-flex items-center gap-1.5 text-[11px] font-mono text-slate-400 dark:text-slate-500">
                <kbd className="rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 text-[10px] font-semibold text-slate-600 dark:border-slate-700 dark:bg-slate-800/80 dark:text-slate-300">
                  Ctrl
                </kbd>
                <span>+</span>
                <kbd className="rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 text-[10px] font-semibold text-slate-600 dark:border-slate-700 dark:bg-slate-800/80 dark:text-slate-300">
                  Enter
                </kbd>
                <span className="ml-0.5">to scan</span>
              </span>
            </div>

            {/* Active Channel Form */}
            <form
              className="mt-5"
              onSubmit={(e) => {
                e.preventDefault();
                executeScan();
              }}
            >
              {channel === 'url' && (
                <div className="space-y-4">
                  <label htmlFor="url-scan-input" className="sr-only">
                    Website URL to scan
                  </label>
                  <div className="flex flex-col sm:flex-row gap-3">
                    <div className="relative flex-1">
                      <Globe
                        className="h-4 w-4 text-slate-400 dark:text-slate-500 absolute left-4 top-1/2 -translate-y-1/2 pointer-events-none"
                        aria-hidden="true"
                      />
                      <input
                        id="url-scan-input"
                        type="text"
                        value={urlInput}
                        onChange={(e) => setUrlInput(e.target.value)}
                        onKeyDown={handleCtrlEnter}
                        placeholder="Paste URL (https://example.com)"
                        className="w-full rounded-xl bg-slate-50 border border-slate-200 pl-11 pr-10 py-3.5 font-mono text-sm text-slate-900 placeholder:text-slate-400 focus:bg-white focus:border-[var(--accent)] focus:outline-none focus:ring-2 focus:ring-[var(--accent-ring)] dark:bg-[#0B1120] dark:border-slate-700/80 dark:text-slate-100 dark:placeholder:text-slate-500 dark:focus:bg-[#0B1120] transition-all duration-200"
                        disabled={scanning}
                        autoComplete="off"
                        spellCheck={false}
                      />
                      {urlInput && !scanning && (
                        <button
                          type="button"
                          onClick={() => {
                            setUrlInput('');
                            setError(null);
                          }}
                          aria-label="Clear URL input"
                          className="absolute right-3 top-1/2 -translate-y-1/2 rounded-full p-1 text-slate-400 hover:bg-slate-200/70 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-100 transition-colors"
                        >
                          <X className="h-4 w-4" aria-hidden="true" />
                        </button>
                      )}
                    </div>
                    <button
                      type="submit"
                      disabled={scanning}
                      className="cv-accent-btn inline-flex items-center justify-center gap-2 rounded-xl px-6 py-3.5 text-sm font-semibold disabled:opacity-60 whitespace-nowrap shrink-0"
                    >
                      {scanning ? (
                        <>
                          <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                          Analyzing…
                        </>
                      ) : (
                        <>
                          <ScanLine className="h-4 w-4" aria-hidden="true" />
                          Analyze URL
                        </>
                      )}
                    </button>
                  </div>

                  {/* Category-tinted Pill Sample Chips */}
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-medium text-slate-500 dark:text-slate-400 mr-0.5">
                      Quick samples:
                    </span>
                    {SAMPLE_URLS.map((sample) => (
                      <button
                        key={sample.value}
                        type="button"
                        disabled={scanning}
                        onClick={() => {
                          setUrlInput(sample.value);
                          setError(null);
                        }}
                        className={`rounded-full border px-3 py-1 text-xs font-medium whitespace-nowrap transition-all duration-200 hover:-translate-y-0.5 ${
                          sample.tone === 'risky'
                            ? 'border-red-200 bg-red-50 text-red-700 hover:border-red-300 hover:bg-red-100/80 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-300 dark:hover:border-red-400/50'
                            : 'border-emerald-200 bg-emerald-50 text-emerald-700 hover:border-emerald-300 hover:bg-emerald-100/80 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-300 dark:hover:border-emerald-400/50'
                        }`}
                      >
                        {sample.label}
                      </button>
                    ))}
                  </div>
                </div>
              )}

              {channel === 'message' && (
                <div className="space-y-4">
                  <label htmlFor="message-scan-input" className="sr-only">
                    Message, SMS, WhatsApp, or email text to analyze
                  </label>
                  <div className="relative">
                    <textarea
                      id="message-scan-input"
                      rows={4}
                      value={messageInput}
                      onChange={(e) => setMessageInput(e.target.value)}
                      onKeyDown={handleCtrlEnter}
                      placeholder="Paste suspicious WhatsApp, SMS, UPI payment request, job offer, or email text…"
                      className="w-full rounded-xl bg-slate-50 border border-slate-200 px-4 py-3.5 pr-10 text-sm text-slate-900 placeholder:text-slate-400 focus:bg-white focus:border-[var(--accent)] focus:outline-none focus:ring-2 focus:ring-[var(--accent-ring)] dark:bg-[#0B1120] dark:border-slate-700/80 dark:text-slate-100 dark:placeholder:text-slate-500 dark:focus:bg-[#0B1120] transition-all duration-200 leading-relaxed resize-y"
                      disabled={scanning}
                    />
                    {messageInput && !scanning && (
                      <button
                        type="button"
                        onClick={() => {
                          setMessageInput('');
                          setError(null);
                        }}
                        aria-label="Clear message input"
                        className="absolute right-3 top-3 rounded-full p-1 text-slate-400 hover:bg-slate-200/70 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-100 transition-colors"
                      >
                        <X className="h-4 w-4" aria-hidden="true" />
                      </button>
                    )}
                  </div>

                  <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-xs font-medium text-slate-500 dark:text-slate-400 mr-0.5">
                        Quick samples:
                      </span>
                      {SAMPLE_MESSAGES.map((sample) => (
                        <button
                          key={sample.label}
                          type="button"
                          disabled={scanning}
                          onClick={() => {
                            setMessageInput(sample.value);
                            setError(null);
                          }}
                          className={`rounded-full border px-3 py-1 text-xs font-medium whitespace-nowrap transition-all duration-200 hover:-translate-y-0.5 ${
                            sample.tone === 'risky'
                              ? 'border-red-200 bg-red-50 text-red-700 hover:border-red-300 hover:bg-red-100/80 dark:border-red-500/30 dark:bg-red-500/10 dark:text-red-300 dark:hover:border-red-400/50'
                              : sample.tone === 'warn'
                              ? 'border-amber-200 bg-amber-50 text-amber-800 hover:border-amber-300 hover:bg-amber-100/80 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300 dark:hover:border-amber-400/50'
                              : 'border-emerald-200 bg-emerald-50 text-emerald-700 hover:border-emerald-300 hover:bg-emerald-100/80 dark:border-emerald-500/30 dark:bg-emerald-500/10 dark:text-emerald-300 dark:hover:border-emerald-400/50'
                          }`}
                        >
                          {sample.label}
                        </button>
                      ))}
                    </div>

                    <button
                      type="submit"
                      disabled={scanning}
                      className="cv-accent-btn inline-flex items-center justify-center gap-2 rounded-xl px-6 py-3 text-sm font-semibold disabled:opacity-60 whitespace-nowrap shrink-0"
                    >
                      {scanning ? (
                        <>
                          <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                          Analyzing…
                        </>
                      ) : (
                        <>
                          <ScanLine className="h-4 w-4" aria-hidden="true" />
                          Analyze Message
                        </>
                      )}
                    </button>
                  </div>
                </div>
              )}

              {channel === 'image' && (
                <div className="space-y-4">
                  <input
                    ref={fileInputRef}
                    type="file"
                    accept="image/png,image/jpeg,image/webp,image/gif"
                    className="sr-only"
                    id="qr-image-input"
                    onChange={(e) => handleFileChosen(e.target.files?.[0] ?? null)}
                  />
                  <div
                    onDragOver={(e) => {
                      e.preventDefault();
                      setIsDragging(true);
                    }}
                    onDragLeave={() => setIsDragging(false)}
                    onDrop={(e) => {
                      e.preventDefault();
                      setIsDragging(false);
                      const file = e.dataTransfer.files?.[0] ?? null;
                      handleFileChosen(file);
                    }}
                    className={`group flex flex-col items-center justify-center rounded-xl border-2 border-dashed p-6 sm:p-7 text-center transition-all duration-200 ${
                      isDragging
                        ? 'border-[var(--accent)] bg-[var(--accent-soft)]'
                        : 'border-slate-300 bg-slate-50/70 hover:border-[var(--accent-border)] hover:bg-[var(--accent-soft)] dark:border-slate-700 dark:bg-[#0B1120]/70 dark:hover:border-[var(--accent-border)]'
                    }`}
                  >
                    {imagePreviewUrl && selectedFile ? (
                      <div className="w-full flex flex-col sm:flex-row items-center gap-4 text-left">
                        <img
                          src={imagePreviewUrl}
                          alt="Uploaded QR code or screenshot preview"
                          referrerPolicy="no-referrer"
                          className="h-24 w-24 rounded-xl object-cover border border-slate-200 bg-white dark:border-slate-700 dark:bg-[#070B14] shrink-0"
                        />
                        <div className="min-w-0 flex-1">
                          <p className="font-medium text-sm text-slate-900 dark:text-slate-100 truncate">
                            {selectedFile.name}
                          </p>
                          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 font-mono tabular-nums">
                            {(selectedFile.size / 1024).toFixed(1)} KB · {selectedFile.type}
                          </p>
                          {decodingQr ? (
                            <p className="mt-2 inline-flex items-center gap-1.5 text-xs text-[var(--accent-text)]">
                              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                              Checking for embedded QR code locally…
                            </p>
                          ) : decodedQrPayload ? (
                            <div className="mt-2 rounded-xl bg-[var(--accent-soft)] border border-[var(--accent-border)] px-3 py-1.5">
                              <p className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[var(--accent-text)]">
                                QR Code Decoded Locally
                              </p>
                              <p className="font-mono text-xs text-slate-900 dark:text-slate-100 break-all mt-0.5">
                                {decodedQrPayload}
                              </p>
                            </div>
                          ) : (
                            <p className="mt-2 text-xs text-slate-500 dark:text-slate-400">
                              Ready for visual scam forensics &amp; text extraction.
                            </p>
                          )}
                        </div>
                        <button
                          type="button"
                          onClick={() => handleFileChosen(null)}
                          aria-label="Remove uploaded image"
                          className="rounded-full p-2 text-slate-500 hover:bg-slate-200/70 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-slate-800 dark:hover:text-slate-100 transition-colors"
                        >
                          <X className="h-4 w-4" aria-hidden="true" />
                        </button>
                      </div>
                    ) : (
                      <>
                        <span className="mb-3 flex h-12 w-12 items-center justify-center rounded-xl border border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent-text)] transition-transform duration-200 group-hover:-translate-y-0.5">
                          <Upload className="h-5 w-5" aria-hidden="true" />
                        </span>
                        <p className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                          Drop a QR code image or scam screenshot here
                        </p>
                        <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                          PNG, JPEG, WebP, or GIF up to 6 MB · Local QR decoding + multimodal forensics
                        </p>
                        <button
                          type="button"
                          onClick={() => fileInputRef.current?.click()}
                          className="mt-4 rounded-full border border-slate-200 bg-white px-4 py-1.5 text-xs font-medium text-slate-700 shadow-sm hover:border-[var(--accent-border)] hover:text-[var(--accent-text)] dark:border-slate-700 dark:bg-slate-800 dark:text-slate-200 transition-all duration-200"
                        >
                          Choose Image File
                        </button>
                      </>
                    )}
                  </div>

                  <div className="flex justify-end">
                    <button
                      type="submit"
                      disabled={scanning || !selectedFile}
                      className="cv-accent-btn inline-flex items-center justify-center gap-2 rounded-xl px-6 py-3 text-sm font-semibold disabled:opacity-50 whitespace-nowrap"
                    >
                      {scanning ? (
                        <>
                          <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                          Scanning Image…
                        </>
                      ) : (
                        <>
                          <ScanLine className="h-4 w-4" aria-hidden="true" />
                          Scan Image
                        </>
                      )}
                    </button>
                  </div>
                </div>
              )}

              {error && (
                <div
                  className="mt-4 flex items-center gap-2.5 rounded-xl bg-red-50 border border-red-200 px-4 py-3 text-sm text-red-700 dark:bg-red-500/10 dark:border-red-500/30 dark:text-red-300"
                  role="alert"
                >
                  <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
                  <span>{error}</span>
                </div>
              )}
            </form>

            {/* Animated 4-Step Pipeline Stepper + Shimmer Skeleton Preview */}
            {scanning && (
              <div
                className="mt-6 space-y-5 border-t border-slate-200 dark:border-slate-800 pt-5"
                aria-live="polite"
                aria-label="Real-time threat analysis progress"
              >
                <div className="rounded-xl bg-slate-50 border border-[var(--accent-border)] p-4 dark:bg-[#0B1120]">
                  <div className="relative h-1 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800 mb-4">
                    <div
                      className="absolute inset-y-0 left-0 w-1/3 rounded-full pipeline-shimmer"
                      style={{ backgroundColor: 'var(--accent)' }}
                      aria-hidden="true"
                    />
                  </div>
                  <ol className="grid gap-3 sm:grid-cols-4">
                    {PIPELINE_STEPS.map((step, idx) => {
                      const done = idx < activeStepIdx;
                      const active = idx === activeStepIdx;
                      return (
                        <li
                          key={step.id}
                          className={`flex items-center gap-2 text-xs font-medium transition-colors ${
                            done
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : active
                              ? 'text-[var(--accent-text)]'
                              : 'text-slate-400 dark:text-slate-500'
                          }`}
                        >
                          {done ? (
                            <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
                          ) : active ? (
                            <Loader2 className="h-4 w-4 shrink-0 animate-spin" aria-hidden="true" />
                          ) : (
                            <span
                              className="h-4 w-4 shrink-0 rounded-full border border-slate-300 dark:border-slate-700"
                              aria-hidden="true"
                            />
                          )}
                          <span className="truncate">{step.label}</span>
                        </li>
                      );
                    })}
                  </ol>
                </div>

                {/* Shimmer Skeleton Cards matching Bento Results */}
                <div className="grid gap-4 lg:grid-cols-12" aria-hidden="true">
                  <div className="lg:col-span-4 h-48 rounded-2xl border border-slate-200 dark:border-slate-800 skeleton-shimmer" />
                  <div className="lg:col-span-8 rounded-2xl border border-slate-200 bg-white p-5 space-y-4 dark:border-slate-800 dark:bg-[#0F172A]">
                    <div className="h-4 w-48 rounded-full skeleton-shimmer" />
                    <div className="h-6 w-3/4 rounded-lg skeleton-shimmer" />
                    <div className="grid grid-cols-2 gap-3 pt-2">
                      <div className="h-16 rounded-xl skeleton-shimmer" />
                      <div className="h-16 rounded-xl skeleton-shimmer" />
                      <div className="h-16 rounded-xl skeleton-shimmer" />
                      <div className="h-16 rounded-xl skeleton-shimmer" />
                    </div>
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      </section>

      {/* Scan Results — Bento Grid Layout */}
      {currentReport && !scanning && (
        <div
          ref={reportAnchorRef}
          className="space-y-6 scroll-mt-24 animate-result-enter"
        >
          {/* Top Bento Row: 1/3 Risk Meter + 2/3 Verdict & 2×2 Telemetry Bento Grid */}
          <div className="grid gap-5 lg:grid-cols-12 items-stretch">
            <div className="lg:col-span-4 flex flex-col">
              <div className="flex-1 flex flex-col [&>*]:flex-1">
                <RiskGauge
                  score={currentReport.riskScore}
                  verdict={currentReport.verdict}
                  confidence={currentReport.confidence}
                />
              </div>
            </div>

            <div className="lg:col-span-8 cv-card cv-card-hover rounded-2xl p-5 sm:p-6 flex flex-col justify-between gap-5">
              <div>
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="inline-flex items-center rounded-full border border-[var(--accent-border)] bg-[var(--accent-soft)] px-2.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-[var(--accent-text)]">
                      {currentReport.channel === 'image'
                        ? currentReport.qrDecoded
                          ? 'QR SCAN'
                          : 'IMAGE SCAN'
                        : `${currentReport.channel.toUpperCase()} SCAN`}
                    </span>
                    <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">·</span>
                    <span className="capitalize text-slate-600 dark:text-slate-300 font-medium">
                      {currentReport.threatCategory} threat
                    </span>
                    <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">·</span>
                    <span className="inline-flex items-center rounded-full border border-slate-200 bg-slate-50 px-2 py-0.5 text-[10px] font-medium text-slate-600 dark:border-slate-700 dark:bg-slate-800/80 dark:text-slate-300">
                      {currentReport.citations.length > 0
                        ? `${currentReport.citations.length} verified web source${
                            currentReport.citations.length === 1 ? '' : 's'
                          }`
                        : currentReport.usedGrounding
                        ? 'Grounded web check · No public matches'
                        : 'Live telemetry + AI heuristic analysis'}
                    </span>
                    <span className="text-slate-300 dark:text-slate-600" aria-hidden="true">·</span>
                    <span className="font-mono tabular-nums text-slate-400 dark:text-slate-500">
                      {formattedScanTime}
                    </span>
                  </div>

                  <button
                    type="button"
                    onClick={handleResetScan}
                    className="inline-flex items-center gap-1 rounded-full border border-slate-200 bg-white px-2.5 py-1 text-[11px] font-medium text-slate-600 hover:border-[var(--accent-border)] hover:text-[var(--accent-text)] dark:border-slate-700 dark:bg-[#0B1120] dark:text-slate-300 transition-colors whitespace-nowrap no-print"
                  >
                    <RotateCcw className="h-3 w-3" aria-hidden="true" />
                    New Scan
                  </button>
                </div>

                <p className="mt-3 text-base sm:text-lg font-semibold text-slate-900 dark:text-slate-50 leading-snug">
                  {currentReport.summary}
                </p>

                {currentReport.aiNote && (
                  <p className="mt-2 inline-flex items-center gap-1.5 rounded-full border border-amber-200 bg-amber-50 px-3 py-0.5 text-[11px] font-medium text-amber-800 dark:border-amber-500/30 dark:bg-amber-500/10 dark:text-amber-300">
                    {currentReport.aiNote}
                  </p>
                )}

                {currentReport.qrDecoded && currentReport.qrPayloadText && (
                  <div className="mt-2.5 rounded-xl border border-[var(--accent-border)] bg-[var(--accent-soft)] px-3 py-2 text-xs">
                    <span className="font-mono text-[10px] font-semibold uppercase tracking-wider text-[var(--accent-text)] block">
                      Decoded QR Payload
                    </span>
                    <span className="font-mono text-slate-900 dark:text-slate-100 break-all">
                      {currentReport.qrPayloadText}
                    </span>
                  </div>
                )}

                {currentReport.extractedUrl && (
                  <p className="mt-2.5 font-mono text-xs text-slate-500 dark:text-slate-400 break-all">
                    Target:{' '}
                    <span className="text-[var(--accent-text)]">{currentReport.extractedUrl}</span>
                  </p>
                )}
              </div>

              {/* 2×2 Sharp Telemetry Bento Grid */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                {telemetry ? (
                  <>
                    <TelemetryMetric
                      Icon={Lock}
                      label="SSL / TLS Status"
                      value={
                        telemetry.tls.valid
                          ? 'Valid TLS'
                          : telemetry.tls.hasTls
                          ? 'Invalid Cert'
                          : 'No Valid SSL'
                      }
                      sub={
                        telemetry.tls.daysUntilExpiry !== null &&
                        telemetry.tls.daysUntilExpiry !== undefined
                          ? `${telemetry.tls.daysUntilExpiry}d remaining`
                          : telemetry.tls.issuer
                          ? telemetry.tls.issuer
                          : telemetry.tls.error
                          ? telemetry.tls.error
                          : 'Unverified'
                      }
                      tone={telemetry.tls.valid ? 'safe' : 'risky'}
                    />
                    <TelemetryMetric
                      Icon={CalendarClock}
                      label="Domain Age"
                      value={
                        telemetry.rdap.ageDays !== null && telemetry.rdap.ageDays !== undefined
                          ? telemetry.rdap.ageLabel ?? formatDomainAge(telemetry.rdap.ageDays)
                          : telemetry.rdap.error &&
                            /404|not found|no rdap|unregistered/i.test(telemetry.rdap.error)
                          ? 'Unregistered'
                          : 'No RDAP Record'
                      }
                      sub={
                        telemetry.rdap.isNewDomain
                          ? 'Newly registered (<30d)'
                          : telemetry.rdap.registeredAt
                          ? `Since ${telemetry.rdap.registeredAt.slice(0, 10)}`
                          : telemetry.rdap.registrableDomain || 'Registry pending'
                      }
                      tone={
                        telemetry.rdap.ageDays === null
                          ? 'neutral'
                          : telemetry.rdap.isNewDomain
                          ? 'risky'
                          : telemetry.rdap.ageDays >= 365
                          ? 'safe'
                          : 'warn'
                      }
                    />
                    <TelemetryMetric
                      Icon={Route}
                      label="Redirect Hops"
                      value={
                        !telemetry.dns.resolved
                          ? 'Unreachable'
                          : telemetry.redirects.hops === 0
                          ? '0 hops (Direct)'
                          : `${telemetry.redirects.hops} hop${telemetry.redirects.hops === 1 ? '' : 's'}`
                      }
                      sub={
                        !telemetry.dns.resolved
                          ? 'DNS unresolved'
                          : telemetry.redirects.hops === 0
                          ? telemetry.redirects.lastStatusCode !== null
                            ? `HTTP ${telemetry.redirects.lastStatusCode} · ${telemetry.redirects.finalHost || telemetry.lexical.hostname}`
                            : telemetry.redirects.error
                            ? telemetry.redirects.error
                            : telemetry.dns.addresses[0] || telemetry.lexical.hostname
                          : `→ ${telemetry.redirects.finalHost || telemetry.lexical.hostname}`
                      }
                      tone={
                        !telemetry.dns.resolved
                          ? 'neutral'
                          : telemetry.redirects.crossDomainRedirect || telemetry.redirects.hops >= 3
                          ? 'warn'
                          : 'safe'
                      }
                    />
                  </>
                ) : (
                  <>
                    <TelemetryMetric
                      Icon={Lock}
                      label="Link / SSL Status"
                      value="No Embedded URL"
                      sub={
                        currentReport.channel === 'image'
                          ? 'Pure image text'
                          : 'Text-only message'
                      }
                      tone="neutral"
                    />
                    <TelemetryMetric
                      Icon={Activity}
                      label="Manipulation Signals"
                      value={`${forensics?.manipulationCount ?? 0} signal${
                        (forensics?.manipulationCount ?? 0) === 1 ? '' : 's'
                      }`}
                      sub={
                        forensics && forensics.manipulationCues.length > 0
                          ? forensics.manipulationCues.slice(0, 3).join(', ')
                          : 'No pressure cues'
                      }
                      tone={
                        forensics?.scamVector === 'Transactional OTP' ||
                        (forensics?.manipulationCount ?? 0) === 0
                          ? 'safe'
                          : (forensics?.manipulationCount ?? 0) >= 3
                          ? 'risky'
                          : 'warn'
                      }
                    />
                    <TelemetryMetric
                      Icon={Target}
                      label="Scam Vector / Lure"
                      value={forensics?.scamVector ?? 'Standard Informational'}
                      sub={`${forensics?.wordCount ?? 0} words · ${forensics?.entityCount ?? 0} entit${
                        (forensics?.entityCount ?? 0) === 1 ? 'y' : 'ies'
                      }`}
                      tone={
                        forensics?.scamVector === 'Transactional OTP' ||
                        forensics?.scamVector === 'Standard Informational'
                          ? 'safe'
                          : forensics?.hasOffPlatformHandle ||
                            forensics?.scamVector === 'Coercion / Authority Lure'
                          ? 'risky'
                          : 'warn'
                      }
                    />
                  </>
                )}
                <TelemetryMetric
                  Icon={ShieldAlert}
                  label="Threat Intel Match"
                  value={
                    currentReport.verdict === 'HIGH RISK'
                      ? 'Flagged'
                      : currentReport.verdict === 'SUSPICIOUS'
                      ? 'Caution'
                      : 'Clear'
                  }
                  sub={
                    currentReport.citations.length > 0
                      ? 'Google Search verified'
                      : currentReport.aiNote && /unavailable/i.test(currentReport.aiNote)
                      ? 'AI + live telemetry'
                      : 'Telemetry & heuristics'
                  }
                  tone={
                    currentReport.verdict === 'HIGH RISK'
                      ? 'risky'
                      : currentReport.verdict === 'SUSPICIOUS'
                      ? 'warn'
                      : 'safe'
                  }
                />
              </div>

              {/* Expandable Raw Network Trace */}
              {telemetry && (
                <div className="pt-1 border-t border-slate-200 dark:border-slate-800">
                  <button
                    type="button"
                    onClick={() => setShowTechDetails((prev) => !prev)}
                    className="inline-flex items-center gap-1.5 pt-2 text-xs font-medium text-[var(--accent-text)] hover:opacity-80 transition-opacity"
                  >
                    {showTechDetails ? (
                      <ChevronUp className="h-3.5 w-3.5" aria-hidden="true" />
                    ) : (
                      <ChevronDown className="h-3.5 w-3.5" aria-hidden="true" />
                    )}
                    {showTechDetails
                      ? 'Hide live DNS, TLS & redirect trace'
                      : 'Inspect live DNS, TLS & redirect trace'}
                  </button>

                  {showTechDetails && (
                    <div className="mt-3 grid gap-4 rounded-xl bg-slate-50 border border-slate-200 p-4 text-xs sm:grid-cols-2 dark:bg-[#0B1120] dark:border-slate-800">
                      <div>
                        <p className="font-semibold text-slate-900 dark:text-slate-100 mb-1">
                          DNS Resolution
                        </p>
                        <p className="font-mono text-slate-700 dark:text-slate-300 break-all">
                          {telemetry.dns.resolved
                            ? [...telemetry.dns.addresses, ...telemetry.dns.ipv6Addresses]
                                .slice(0, 4)
                                .join(', ')
                            : telemetry.dns.error || 'No records returned'}
                        </p>
                        <p className="mt-1 text-slate-500 font-mono tabular-nums">
                          Latency: {telemetry.dns.latencyMs}ms · Entropy: {telemetry.lexical.entropy}
                        </p>
                      </div>
                      <div>
                        <p className="font-semibold text-slate-900 dark:text-slate-100 mb-1">
                          TLS Certificate
                        </p>
                        <p className="font-mono text-slate-700 dark:text-slate-300 break-words">
                          Issuer: {telemetry.tls.issuer ?? 'None'} · Protocol:{' '}
                          {telemetry.tls.protocol ?? 'Unavailable'}
                        </p>
                        <p className="mt-1 text-slate-500 font-mono tabular-nums">
                          Expiry:{' '}
                          {telemetry.tls.validTo
                            ? telemetry.tls.validTo.slice(0, 10)
                            : telemetry.tls.error ?? 'Unavailable'}
                        </p>
                      </div>
                      <div className="sm:col-span-2 border-t border-slate-200 dark:border-slate-800 pt-3">
                        <p className="font-semibold text-slate-900 dark:text-slate-100 mb-1.5">
                          Redirect Chain
                        </p>
                        <div className="space-y-1 font-mono text-slate-700 dark:text-slate-300 break-all">
                          {telemetry.redirects.chain.map((hop, idx) => (
                            <div key={idx} className="flex items-start gap-2">
                              <span className="text-[var(--accent-text)] font-semibold tabular-nums shrink-0">
                                {hop.statusCode ?? '—'}
                              </span>
                              <span>{hop.url}</span>
                              {hop.location && (
                                <ArrowRight
                                  className="h-3 w-3 mt-0.5 shrink-0 text-slate-400"
                                  aria-hidden="true"
                                />
                              )}
                            </div>
                          ))}
                          {telemetry.redirects.error && (
                            <p className="text-amber-700 dark:text-amber-400">
                              {telemetry.redirects.error}
                            </p>
                          )}
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          </div>

          {/* Middle Explainability Row & Bottom Action Strip */}
          <RedFlagReport
            report={currentReport}
            onSaveTranslation={onSaveTranslation}
            onPracticeThreat={onPracticeThreat}
          />
        </div>
      )}

      {/* Clean 3-Column Bento Feature Strip */}
      <section className="grid gap-4 md:grid-cols-3 pt-2">
        {[
          {
            Icon: Network,
            title: 'Live Network Forensics',
            desc: 'Parallel DNS, TLS issuer & expiry, IANA/NIXI RDAP domain-age, and SSRF-safe HTTP redirect checks.',
          },
          {
            Icon: Sparkles,
            title: 'Grounded Web Intelligence',
            desc: 'Cross-checks domains, SMS lures, and QR screenshots against live advisories with clickable sources.',
          },
          {
            Icon: GraduationCap,
            title: 'Multilingual & Educational',
            desc: 'Explains red-flag reports across English, all 22 scheduled Indian languages, Hinglish, and custom dialects.',
          },
        ].map(({ Icon, title, desc }) => (
          <div
            key={title}
            className="cv-card cv-card-hover rounded-2xl p-5 flex items-start gap-4"
          >
            <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[var(--accent-border)] bg-[var(--accent-soft)] text-[var(--accent-text)]">
              <Icon className="h-5 w-5" aria-hidden="true" />
            </span>
            <div className="min-w-0">
              <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
                {title}
              </h2>
              <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                {desc}
              </p>
            </div>
          </div>
        ))}
      </section>
    </div>
  );
}

function TelemetryMetric({
  Icon,
  label,
  value,
  sub,
  tone,
}: {
  Icon: typeof Lock;
  label: string;
  value: string;
  sub: string;
  tone: 'safe' | 'warn' | 'risky' | 'neutral';
}) {
  const styles =
    tone === 'safe'
      ? {
          value: 'text-emerald-700 dark:text-emerald-400',
          dot: 'bg-emerald-600 dark:bg-emerald-400',
          iconWrap:
            'border-emerald-200 bg-emerald-50 text-emerald-700 dark:border-emerald-500/25 dark:bg-emerald-500/10 dark:text-emerald-400',
        }
      : tone === 'warn'
      ? {
          value: 'text-amber-700 dark:text-amber-400',
          dot: 'bg-amber-600 dark:bg-amber-400',
          iconWrap:
            'border-amber-200 bg-amber-50 text-amber-700 dark:border-amber-500/25 dark:bg-amber-500/10 dark:text-amber-400',
        }
      : tone === 'risky'
      ? {
          value: 'text-red-700 dark:text-red-400',
          dot: 'bg-red-600 dark:bg-red-400',
          iconWrap:
            'border-red-200 bg-red-50 text-red-700 dark:border-red-500/25 dark:bg-red-500/10 dark:text-red-400',
        }
      : {
          value: 'text-slate-900 dark:text-slate-100',
          dot: 'bg-slate-400 dark:bg-slate-500',
          iconWrap:
            'border-slate-200 bg-slate-100 text-slate-600 dark:border-slate-700 dark:bg-slate-800 dark:text-slate-300',
        };

  return (
    <div className="rounded-xl border border-slate-200/80 bg-slate-50 p-3.5 transition-all duration-200 hover:border-slate-300 dark:border-slate-800 dark:bg-[#0B1120] dark:hover:border-slate-700">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <span
            className={`flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border ${styles.iconWrap}`}
          >
            <Icon className="h-3.5 w-3.5" aria-hidden="true" />
          </span>
          <span className="text-[11px] font-medium text-slate-600 dark:text-slate-400 truncate">
            {label}
          </span>
        </div>
        <span
          className={`h-1.5 w-1.5 shrink-0 rounded-full ${styles.dot}`}
          aria-hidden="true"
        />
      </div>
      <p
        title={value}
        className={`mt-2.5 font-mono text-sm font-semibold tabular-nums leading-snug break-words ${styles.value}`}
      >
        {value}
      </p>
      <p title={sub} className="mt-0.5 text-[11px] text-slate-500 truncate">
        {sub}
      </p>
    </div>
  );
}
