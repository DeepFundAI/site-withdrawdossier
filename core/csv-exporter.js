/**
 * RFC-4180 compliant WithdrawDossier Local v1.0.1 CSV Exporters (Bilingual EN / DE).
 * Enforces leading UTF-8 BOM (\uFEFF), leading-whitespace formula neutralization
 * (/^\s*[=+\-@\t\r]/ prefixed with '), and automatic PII snippet redaction.
 * Pure ES Module (zero DOM, zero network, 100% ASCII source).
 */
import { redactSensitiveSnippets } from './withdraw-analyzer.js';
import { getLocalizedRule, normalizeLang } from './withdraw-rule-db.js';

const UTF8_BOM = '\uFEFF';
const FORMULA_TRIGGER_RE = /^\s*[=+\-@\t\r]/;

export function neutralizeCsvFormula(value) {
  const raw = value === null || value === undefined ? '' : String(value);
  const scrubbed = redactSensitiveSnippets(raw);
  if (scrubbed.length > 0 && FORMULA_TRIGGER_RE.test(scrubbed)) {
    return `'${scrubbed}`;
  }
  return scrubbed;
}

export function escapeCsvCell(value) {
  const safe = neutralizeCsvFormula(value);
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

function toCsvRow(cells) {
  return cells.map(escapeCsvCell).join(',');
}

export function exportWithdrawPageMatrixCsv(dossier, options = {}) {
  const lang = normalizeLang(options.lang || dossier?.reportLang || dossier?.brand?.reportLang || 'en');
  const headers =
    lang === 'de'
      ? [
          'Seiten-Nr.',
          'Seiten-ID',
          'Seitentitel',
          'Seitenrolle',
          'Seiten-URL',
          'Abrufstatus',
          'Widerrufsbutton (\u00a7 356a)',
          'K\u00fcndigungsbutton (\u00a7 312k)',
          'Abo-Hinweise',
          'Login-Schranke',
          'Versteckt / Kontrast-Risiko',
          'Dark-Pattern-Signale',
          'Erkannte Shop-/Abo-Plattformen',
          'Kritisch',
          'Hoch',
          'Mittel',
          'Hinweis',
          'Seiten-Score',
          'Status',
          'Regelstand',
        ]
      : [
          'Page Index',
          'Page ID',
          'Page Title',
          'Page Role',
          'Page URL',
          'Fetch Status',
          'Withdrawal Button (Art. 11a / \u00a7 356a)',
          'Cancellation Button (\u00a7 312k)',
          'Subscription Cues',
          'Login Wall',
          'Hidden / Low-Contrast Risk',
          'Dark Pattern Signals',
          'Detected Storefront / Billing Stack',
          'Critical',
          'High',
          'Medium',
          'Low',
          'Page Score',
          'Status',
          'Rule Snapshot Date',
        ];

  const rows = [toCsvRow(headers)];
  const pages = Array.isArray(dossier?.pages) ? dossier.pages : [];
  const snapshotDate = dossier?.dictionaryUpdatedAt || '2026-12-27';

  for (const p of pages) {
    const fetchLabel = p.fetchFailed
      ? `FAILED (${p.fetchStatus ?? 'ERR'})`
      : p.fetchStatus !== null && p.fetchStatus !== undefined
        ? String(p.fetchStatus)
        : 'LIVE_DOM';
    const wdLabel = p.fetchFailed
      ? 'Skipped'
      : p.pageRole === 'withdrawal_form'
        ? p.hasWithdrawalConfirm
          ? 'STEP2_OK'
          : 'STEP2_DEFECT'
        : p.hasVisibleWithdrawalEntry
          ? 'VISIBLE_OK'
          : 'MISSING';
    const cancelLabel = p.fetchFailed
      ? 'Skipped'
      : p.pageRole === 'cancellation_form'
        ? p.hasCancellationConfirm
          ? 'STEP2_OK'
          : 'STEP2_DEFECT'
        : !p.hasSubscriptionCues
          ? 'N/A'
          : p.hasVisibleCancellationEntry
            ? 'VISIBLE_OK'
            : 'MISSING';

    rows.push(
      toCsvRow([
        p.pageNumber ?? '',
        p.pageId || '',
        p.title || '',
        p.pageRole || 'storefront',
        p.url || '',
        fetchLabel,
        wdLabel,
        cancelLabel,
        p.hasSubscriptionCues ? 'YES' : 'NO',
        p.hasLoginWall ? 'BLOCKED' : 'OK',
        p.hasHiddenOrLowContrastControl ? 'RISK' : 'OK',
        p.darkPatternCount ?? 0,
        Array.isArray(p.detectedPlatforms) && p.detectedPlatforms.length > 0 ? p.detectedPlatforms.join('; ') : 'None',
        p.criticalCount ?? 0,
        p.highCount ?? 0,
        p.mediumCount ?? 0,
        p.lowCount ?? 0,
        p.pageScore ?? 0,
        String(p.status || 'fail').toUpperCase(),
        snapshotDate,
      ])
    );
  }
  return `${UTF8_BOM}${rows.join('\r\n')}\r\n`;
}

export function exportRemediationRegisterCsv(dossier, options = {}) {
  const lang = normalizeLang(options.lang || dossier?.reportLang || dossier?.brand?.reportLang || 'en');
  const headers =
    lang === 'de'
      ? [
          'Befund-ID',
          'Regelcode',
          'Regel-ID',
          'Schweregrad',
          'Kategorie',
          'Seiten-ID',
          'Seitentitel',
          'Seiten-URL',
          'Titel',
          'Gesetzlicher Anker (RL (EU) 2023/2673 / \u00a7 356a / \u00a7 312k BGB)',
          'Beobachteter Befund (PII-bereinigt)',
          'Empfohlene technische Behebung',
        ]
      : [
          'Finding ID',
          'Rule Code',
          'Rule ID',
          'Severity',
          'Category',
          'Page ID',
          'Page Title',
          'Page URL',
          'Title',
          'Statutory Anchor (Dir. (EU) 2023/2673 / \u00a7 356a / \u00a7 312k BGB)',
          'Observed Evidence (PII-Scrubbed)',
          'Recommended Technical Remediation',
        ];

  const rows = [toCsvRow(headers)];
  const findings = Array.isArray(dossier?.findings) ? dossier.findings : [];
  for (const f of findings) {
    const loc = getLocalizedRule(f.ruleId || f.code, lang);
    rows.push(
      toCsvRow([
        f.id || '',
        f.code || '',
        f.ruleId || '',
        String(f.severity || 'medium').toUpperCase(),
        f.category || '',
        f.pageId || '',
        f.pageTitle || '',
        f.pageUrl || '',
        loc?.title || f.title || '',
        loc?.statutoryAnchor || f.statutoryAnchor || '',
        f.evidence || '',
        loc?.remediation || f.remediation || '',
      ])
    );
  }
  return `${UTF8_BOM}${rows.join('\r\n')}\r\n`;
}
