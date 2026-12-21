import { formatDomainAge, safeExternalHref } from '../lib/security';
import { computeMessageForensics } from '../lib/messageHeuristics';
import { isRtlLanguage, resolveLanguageOption } from '../constants/languages';
import type { LanguageCode, ScanReport } from '../types';

function escapeHtml(value: string): string {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

const NOTO_FONTS_URL =
  'https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;600;700&family=Noto+Sans+Arabic:wght@400;500;600;700&family=Noto+Sans+Bengali:wght@400;500;600;700&family=Noto+Sans+Devanagari:wght@400;500;600;700&family=Noto+Sans+Gujarati:wght@400;500;600;700&family=Noto+Sans+Gurmukhi:wght@400;500;600;700&family=Noto+Sans+Kannada:wght@400;500;600;700&family=Noto+Sans+Malayalam:wght@400;500;600;700&family=Noto+Sans+Meetei+Mayek:wght@400;500;600;700&family=Noto+Sans+Ol+Chiki:wght@400;500;600;700&family=Noto+Sans+Oriya:wght@400;500;600;700&family=Noto+Sans+Tamil:wght@400;500;600;700&family=Noto+Sans+Telugu:wght@400;500;600;700&family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap';

interface ExportViewContent {
  summary: string;
  plainLanguageReasons: string[];
  actionChecklist: string[];
  redFlags: Array<{ title: string; detail: string; severity: string; source: string }>;
  verdictLabel?: string;
}

export interface ExportLanguageMeta {
  name?: string;
  dir?: 'ltr' | 'rtl';
}

function getSourceStatusText(report: ScanReport): string {
  if (report.citations.length > 0) {
    return `${report.citations.length} verified web source${report.citations.length === 1 ? '' : 's'}`;
  }
  if (report.usedGrounding) {
    return 'Grounded web check completed · No public matches';
  }
  return 'Live telemetry + AI heuristic analysis';
}

function getTelemetryRows(report: ScanReport): Array<{ label: string; value: string; sub: string }> {
  const t = report.telemetry;
  const threatMatch = {
    label: 'Threat Intel Match',
    value:
      report.verdict === 'HIGH RISK'
        ? 'Flagged'
        : report.verdict === 'SUSPICIOUS'
        ? 'Caution'
        : 'Clear',
    sub: getSourceStatusText(report),
  };

  if (t) {
    const sslValue = t.tls.valid ? 'Valid TLS' : t.tls.hasTls ? 'Invalid Cert' : 'No Valid SSL';
    const sslSub =
      t.tls.daysUntilExpiry !== null && t.tls.daysUntilExpiry !== undefined
        ? `${t.tls.daysUntilExpiry}d remaining`
        : t.tls.issuer || t.tls.error || 'Unverified';

    const ageValue =
      t.rdap.ageDays !== null && t.rdap.ageDays !== undefined
        ? t.rdap.ageLabel ?? formatDomainAge(t.rdap.ageDays)
        : t.rdap.error && /404|not found|no rdap|unregistered/i.test(t.rdap.error)
        ? 'Unregistered'
        : 'No RDAP Record';
    const ageSub = t.rdap.isNewDomain
      ? 'Newly registered (<30d)'
      : t.rdap.registeredAt
      ? `Since ${t.rdap.registeredAt.slice(0, 10)}`
      : t.rdap.registrableDomain || 'Registry pending';

    const hopValue = !t.dns.resolved
      ? 'Unreachable'
      : t.redirects.hops === 0
      ? '0 hops (Direct)'
      : `${t.redirects.hops} hop${t.redirects.hops === 1 ? '' : 's'}`;
    const hopSub = !t.dns.resolved
      ? 'DNS unresolved'
      : t.redirects.hops === 0
      ? t.redirects.lastStatusCode !== null
        ? `HTTP ${t.redirects.lastStatusCode} · ${t.redirects.finalHost || t.lexical.hostname}`
        : t.redirects.error || t.dns.addresses[0] || t.lexical.hostname
      : `→ ${t.redirects.finalHost || t.lexical.hostname}`;

    return [
      { label: 'SSL / TLS Status', value: sslValue, sub: sslSub },
      { label: 'Domain Age', value: ageValue, sub: ageSub },
      { label: 'Redirect Hops', value: hopValue, sub: hopSub },
      threatMatch,
    ];
  }

  const f = report.messageForensics ?? computeMessageForensics(report.analyzedText);
  return [
    {
      label: 'Link / SSL Status',
      value: 'No Embedded URL',
      sub: report.channel === 'image' ? 'Pure image text' : 'Text-only message',
    },
    {
      label: 'Manipulation Signals',
      value: `${f.manipulationCount} signal${f.manipulationCount === 1 ? '' : 's'}`,
      sub: f.manipulationCues.length > 0 ? f.manipulationCues.slice(0, 3).join(', ') : 'No pressure cues',
    },
    {
      label: 'Scam Vector / Lure',
      value: f.scamVector,
      sub: `${f.wordCount} words · ${f.entityCount} entit${f.entityCount === 1 ? 'y' : 'ies'}`,
    },
    threatMatch,
  ];
}

export function buildPlainTextSummary(
  report: ScanReport,
  content: ExportViewContent,
  language: LanguageCode,
  langMeta?: ExportLanguageMeta
): string {
  const dt = new Date(report.scannedAt);
  const resolved = resolveLanguageOption(language, langMeta?.name);
  const verdictDisplay =
    content.verdictLabel && language !== 'en'
      ? `${content.verdictLabel} (${report.verdict})`
      : report.verdict;
  const lines = [
    `CyberVanguard Threat Report (${verdictDisplay} — ${report.riskScore}/100)`,
    `Scan ID: ${report.id}`,
    `Timestamp: ${dt.toLocaleString()} (${dt.toISOString().replace('T', ' ').slice(0, 19)} UTC)`,
    `Channel: ${report.qrDecoded ? 'QR Code Scan' : report.channel.toUpperCase()} | Category: ${report.threatCategory}`,
    `Target: ${report.extractedUrl || report.qrPayloadText || report.inputPreview}`,
    `Language: ${resolved.name} (${language}) | Status: ${getSourceStatusText(report)}`,
    '',
    `Summary: ${content.summary}`,
  ];

  if (content.plainLanguageReasons.length > 0) {
    lines.push('', 'Key Findings:');
    for (const r of content.plainLanguageReasons) lines.push(`- ${r}`);
  }
  if (content.actionChecklist.length > 0) {
    lines.push('', 'Recommended Next Steps:');
    for (const s of content.actionChecklist) lines.push(`- ${s}`);
  }
  if (report.verdict === 'HIGH RISK') {
    lines.push('', 'Emergency Fraud Support: Report at https://cybercrime.gov.in or call Helpline 1930.');
  }
  lines.push('', '— CyberVanguard | The Innovengers (Sohini Rudra • Sudipta Mondal • Sukrit Sarkar)');
  return lines.join('\n');
}

export function buildPrintableHtmlReport(
  report: ScanReport,
  content: ExportViewContent,
  language: LanguageCode,
  langMeta?: ExportLanguageMeta
): string {
  const dt = new Date(report.scannedAt);
  const resolved = resolveLanguageOption(language, langMeta?.name);
  const dir: 'ltr' | 'rtl' =
    langMeta?.dir ?? (isRtlLanguage(language, resolved.name) ? 'rtl' : 'ltr');
  const verdictDisplay =
    content.verdictLabel && language !== 'en'
      ? `${content.verdictLabel} (${report.verdict})`
      : report.verdict;
  const localTs = dt.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' });
  const utcTs = `${dt.toISOString().replace('T', ' ').slice(0, 19)} UTC`;
  const verdictColor =
    report.verdict === 'HIGH RISK'
      ? { bg: '#FEF2F2', border: '#FECACA', text: '#B91C1C' }
      : report.verdict === 'SUSPICIOUS'
      ? { bg: '#FFFBEB', border: '#FDE68A', text: '#B45309' }
      : { bg: '#ECFDF5', border: '#A7F3D0', text: '#047857' };

  const telemetryCards = getTelemetryRows(report)
    .map(
      (row) => `
      <div class="metric">
        <div class="metric-label">${escapeHtml(row.label)}</div>
        <div class="metric-value">${escapeHtml(row.value)}</div>
        <div class="metric-sub">${escapeHtml(row.sub)}</div>
      </div>`
    )
    .join('');

  const reasonsHtml = content.plainLanguageReasons
    .map((r) => `<li>${escapeHtml(r)}</li>`)
    .join('');

  const actionsHtml = content.actionChecklist
    .map((a) => `<li><span class="chk">&#9744;</span> ${escapeHtml(a)}</li>`)
    .join('');

  const flagsHtml =
    content.redFlags.length > 0
      ? content.redFlags
          .map(
            (f) => `
        <tr>
          <td class="flag-title">${escapeHtml(f.title)}<div class="flag-detail">${escapeHtml(f.detail)}</div></td>
          <td class="flag-meta"><span class="pill pill-${escapeHtml(f.severity)}">${escapeHtml(f.severity.toUpperCase())}</span></td>
          <td class="flag-meta mono">${escapeHtml(f.source)}</td>
        </tr>`
          )
          .join('')
      : `<tr><td colspan="3" class="muted">No specific red-flag indicators were triggered for this input.</td></tr>`;

  const citationsHtml =
    report.citations.length > 0
      ? `<ul class="sources">${report.citations
          .map((c) => {
            const href = safeExternalHref(c.url);
            if (!href) return '';
            return `<li><a href="${escapeHtml(href)}" target="_blank" rel="noopener noreferrer">${escapeHtml(c.title)}</a><span class="muted"> — ${escapeHtml(href)}</span></li>`;
          })
          .join('')}</ul>`
      : `<p class="status-note">${escapeHtml(getSourceStatusText(report))}</p>`;

  const emergencyBanner =
    report.verdict === 'HIGH RISK'
      ? `<div class="emergency">
          <strong>Emergency Cyber Fraud Support:</strong> If money, OTPs, or credentials were shared, immediately report at
          <a href="https://cybercrime.gov.in" target="_blank" rel="noopener noreferrer">cybercrime.gov.in</a> or call Helpline <strong>1930</strong>.
        </div>`
      : '';

  const qrBlock =
    report.qrDecoded && report.qrPayloadText
      ? `<div class="target-row"><strong>Decoded QR Payload:</strong> <span class="mono">${escapeHtml(report.qrPayloadText)}</span></div>`
      : '';

  const targetDisplay = report.extractedUrl || report.analyzedText;

  return `<!doctype html>
<html lang="${escapeHtml(language)}" dir="${escapeHtml(dir)}">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>CyberVanguard Report — ${escapeHtml(report.id)}</title>
<link rel="preconnect" href="https://fonts.googleapis.com" />
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
<link href="${NOTO_FONTS_URL}" rel="stylesheet" />
<style>
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 32px;
    background: #F8FAFC;
    color: #0F172A;
    font-family: "Plus Jakarta Sans", "Noto Sans Devanagari", "Noto Sans Bengali", "Noto Sans Tamil", "Noto Sans Telugu", "Noto Sans Kannada", "Noto Sans Malayalam", "Noto Sans Gujarati", "Noto Sans Gurmukhi", "Noto Sans Oriya", "Noto Sans Arabic", "Noto Sans Ol Chiki", "Noto Sans Meetei Mayek", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    line-height: ${dir === 'rtl' ? '1.85' : language === 'en' ? '1.5' : '1.75'};
  }
  .mono { direction: ltr; unicode-bidi: isolate; font-family: "JetBrains Mono", ui-monospace, SFMono-Regular, Menlo, monospace; }
  [dir="rtl"] ul { padding-left: 0; padding-right: 18px; }
  [dir="rtl"] .chk { margin-right: 0; margin-left: 6px; }
  [dir="rtl"] .flag-meta { text-align: left; }
  [dir="rtl"] .meta { text-align: left; }
  .sheet {
    max-width: 820px;
    margin: 0 auto;
    background: #FFFFFF;
    border: 1px solid #E2E8F0;
    border-radius: 16px;
    padding: 32px 36px;
    box-shadow: 0 8px 24px -16px rgba(15, 23, 42, 0.16);
  }
  .header {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 16px;
    border-bottom: 1px solid #E2E8F0;
    padding-bottom: 20px;
  }
  .brand { font-size: 20px; font-weight: 800; letter-spacing: -0.02em; color: #0F172A; }
  .brand-sub { font-size: 12px; color: #64748B; margin-top: 2px; }
  .meta { text-align: right; font-size: 11px; color: #475569; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .hero {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 20px;
    margin: 22px 0;
    padding: 18px 20px;
    border-radius: 12px;
    background: ${verdictColor.bg};
    border: 1px solid ${verdictColor.border};
  }
  .verdict-badge {
    display: inline-block;
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.06em;
    color: ${verdictColor.text};
    text-transform: uppercase;
  }
  .summary { font-size: 15px; font-weight: 600; color: #0F172A; margin: 6px 0 0; }
  .score-box { text-align: center; min-width: 92px; }
  .score-num { font-size: 36px; font-weight: 800; line-height: 1; color: ${verdictColor.text}; font-variant-numeric: tabular-nums; }
  .score-cap { font-size: 11px; color: #64748B; margin-top: 4px; }
  .target-box {
    background: #F8FAFC;
    border: 1px solid #E2E8F0;
    border-radius: 10px;
    padding: 12px 14px;
    font-size: 12px;
    margin-bottom: 20px;
    word-break: break-all;
  }
  .target-row + .target-row { margin-top: 6px; padding-top: 6px; border-top: 1px solid #E2E8F0; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .grid-4 {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 10px;
    margin-bottom: 24px;
  }
  .metric {
    border: 1px solid #E2E8F0;
    background: #F8FAFC;
    border-radius: 10px;
    padding: 10px 12px;
  }
  .metric-label { font-size: 10px; text-transform: uppercase; letter-spacing: 0.05em; color: #64748B; font-weight: 600; }
  .metric-value { font-size: 13px; font-weight: 700; color: #0F172A; margin-top: 4px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  .metric-sub { font-size: 11px; color: #64748B; margin-top: 2px; word-break: break-word; }
  h2 { font-size: 13px; text-transform: uppercase; letter-spacing: 0.05em; color: #334155; margin: 22px 0 10px; border-bottom: 1px solid #F1F5F9; padding-bottom: 6px; }
  ul { margin: 0; padding-left: 18px; font-size: 13px; color: #334155; }
  li { margin-bottom: 6px; }
  ul.actions { list-style: none; padding-left: 0; }
  .chk { color: #64748B; margin-right: 6px; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  td { padding: 8px 6px; border-bottom: 1px solid #F1F5F9; vertical-align: top; }
  .flag-title { font-weight: 600; color: #0F172A; }
  .flag-detail { font-weight: 400; color: #475569; margin-top: 2px; }
  .flag-meta { white-space: nowrap; text-align: right; width: 90px; color: #475569; }
  .pill { display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 10px; font-weight: 700; }
  .pill-high { background: #FEE2E2; color: #B91C1C; }
  .pill-medium { background: #FEF3C7; color: #B45309; }
  .pill-low { background: #EFF6FF; color: #1D4ED8; }
  .emergency {
    margin: 10px 0 14px;
    padding: 12px 14px;
    border-radius: 10px;
    background: #FEF2F2;
    border: 1px solid #FECACA;
    color: #991B1B;
    font-size: 12px;
  }
  .emergency a { color: #991B1B; font-weight: 700; }
  .status-note {
    display: inline-block;
    margin: 0;
    padding: 8px 12px;
    border-radius: 8px;
    background: #F1F5F9;
    border: 1px solid #E2E8F0;
    font-size: 12px;
    color: #475569;
  }
  .sources a { color: #1D4ED8; text-decoration: none; font-weight: 600; }
  .sources a:hover { text-decoration: underline; }
  .muted { color: #64748B; font-size: 11px; }
  .footer {
    margin-top: 28px;
    padding-top: 14px;
    border-top: 1px solid #E2E8F0;
    display: flex;
    justify-content: space-between;
    gap: 12px;
    font-size: 11px;
    color: #64748B;
    flex-wrap: wrap;
  }
  .print-btn {
    margin-bottom: 16px;
    padding: 8px 14px;
    border-radius: 8px;
    border: 1px solid #CBD5E1;
    background: #FFFFFF;
    color: #0F172A;
    font-weight: 600;
    font-size: 12px;
    cursor: pointer;
  }
  @media (max-width: 640px) {
    body { padding: 12px; }
    .sheet { padding: 20px; }
    .grid-4 { grid-template-columns: repeat(2, minmax(0, 1fr)); }
    .header, .hero { flex-direction: column; align-items: flex-start; }
    .meta { text-align: left; }
  }
  @media print {
    body { background: #FFFFFF; padding: 0; }
    .sheet { border: none; box-shadow: none; padding: 0; max-width: none; }
    .print-btn { display: none; }
  }
</style>
</head>
<body>
  <div class="sheet">
    <button class="print-btn" onclick="window.print()">Print / Save as PDF</button>
    <div class="header">
      <div>
        <div class="brand">CyberVanguard Threat Assessment</div>
        <div class="brand-sub">Real-Time Threat Detection &amp; Awareness · THE CODE VIBES HACKATHON 2.0</div>
      </div>
      <div class="meta">
        <div>ID: ${escapeHtml(report.id)}</div>
        <div>${escapeHtml(localTs)}</div>
        <div>${escapeHtml(utcTs)}</div>
      </div>
    </div>

    <div class="hero">
      <div>
        <span class="verdict-badge">${escapeHtml(verdictDisplay)} · ${escapeHtml(report.threatCategory.toUpperCase())} · Confidence ${escapeHtml(String(report.confidence))}%</span>
        <p class="summary">${escapeHtml(content.summary)}</p>
      </div>
      <div class="score-box">
        <div class="score-num">${escapeHtml(String(report.riskScore))}</div>
        <div class="score-cap">Risk Score / 100</div>
      </div>
    </div>

    <div class="target-box" dir="ltr">
      <div class="target-row"><strong>Channel:</strong> ${escapeHtml(report.qrDecoded ? 'QR Code Scan' : report.channel.toUpperCase())} &nbsp;|&nbsp; <strong>Report Language:</strong> ${escapeHtml(resolved.name)} (${escapeHtml(language)})</div>
      ${qrBlock}
      <div class="target-row"><strong>Scanned Target:</strong> <span class="mono">${escapeHtml(targetDisplay)}</span></div>
    </div>

    <div class="grid-4">${telemetryCards}</div>

    <h2>Plain-Language Findings</h2>
    <ul>${reasonsHtml || '<li>No additional findings recorded.</li>'}</ul>

    <h2>Detected Red Flags</h2>
    <table>${flagsHtml}</table>

    <h2>Actionable Next Steps</h2>
    ${emergencyBanner}
    <ul class="actions">${actionsHtml || '<li>Verify links directly through official apps or websites.</li>'}</ul>

    <h2>Verified Web Sources</h2>
    ${citationsHtml}

    <div class="footer">
      <strong>CyberVanguard — The Innovengers (Sohini Rudra • Sudipta Mondal • Sukrit Sarkar)</strong>
      <span>Built for THE CODE VIBES HACKATHON 2.0</span>
    </div>
  </div>
</body>
</html>`;
}

export function downloadHtmlReport(
  report: ScanReport,
  content: ExportViewContent,
  language: LanguageCode,
  langMeta?: ExportLanguageMeta
): void {
  const html = buildPrintableHtmlReport(report, content, language, langMeta);
  const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = `cybervanguard-report-${report.id}.html`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}
