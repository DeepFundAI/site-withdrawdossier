/**
 * WithdrawDossier Local v1.0.1 -- Core Dossier Model, Strict Brand Validation (zero .slice() truncation),
 * Strict Contact Email PII Guard (#1928 P1-3), Strict Batch Snapshot Validation,
 * Full-Chain PII Scrubbing, Tier Slicing, and Web Crypto SHA-256 Fingerprinting.
 * Pure ES Module (zero DOM dependencies, zero network calls, 100% ASCII source).
 */
import {
  DICTIONARY_UPDATED_AT,
  PRODUCT_NAME,
  PRODUCT_VERSION,
  REGULATORY_REFERENCE_PROFILES,
  SCOPE_DISCLAIMER,
  STATUTORY_NOTICE,
  WITHDRAW_RULE_DB,
  normalizeHostname,
  normalizeLang,
} from './withdraw-rule-db.js';
import {
  WITHDRAW_ANALYZER_META,
  analyzeWithdrawBatch,
  redactSensitiveSnippets,
  redactUrlSensitiveQuery,
} from './withdraw-analyzer.js';
import { FREE_FINDING_CAP, FREE_PAGE_CAP } from './license-guard.js';

export const FIELD_LIMITS = Object.freeze({
  agencyName: 80,
  clientName: 80,
  projectTitle: 120,
  auditorName: 60,
  contactEmail: 100,
  reportNotes: 500,
  logoMaxBytes: 250 * 1024,
  logoAllowedMimes: Object.freeze(['image/png', 'image/jpeg']),
});

export const DEFAULT_BRAND_CONFIG = Object.freeze({
  agencyName: 'WithdrawDossier Local Compliance QA Desk',
  clientName: 'EU E-Commerce Storefront Audit Client',
  projectTitle: 'EU Directive (EU) 2023/2673 Art. 11a & \u00a7 356a / \u00a7 312k BGB Pre-Check',
  auditorName: 'EU Digital Compliance QA Reviewer',
  contactEmail: 'compliance-qa@example.com',
  primaryColor: '#0F2942',
  accentColor: '#0D9488',
  logoDataUrl: '',
  reportNotes: '',
  reportLang: 'en',
});

export const STRICT_SINGLE_EMAIL_RE = /^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/;
const HEX_COLOR_RE = /^#[0-9A-Fa-f]{6}$/;
const LOGO_DATA_URL_RE = /^data:(image\/(?:png|jpeg));base64,([A-Za-z0-9+/=\r\n]+)$/;
const HTTP_URL_RE = /^https?:\/\/[^\s/$.?#].[^\s]*$/i;
const EXTRA_WINANSI_CODES = new Set([
  0x0009, 0x000a, 0x000d,
  0x2013, 0x2014, 0x2018, 0x2019, 0x201a, 0x201c, 0x201d, 0x201e,
  0x2022, 0x2026, 0x20ac, 0x2122,
]);

// #1928 P1-3 & #1969 P1-4 strict phone/PII bypass check in email local-part and domain-part
const LOCAL_PART_EMBEDDED_PHONE_RE = new RegExp(
  [
    '\\+1(?:[._-]?\\d){10}(?:$|[._+-])',
    '(?:^|[A-Za-z._+-])\\d{3}[._-]\\d{3}[._-]\\d{4}(?:$|[._+-])',
    '(?:^|[A-Za-z._+-])\\d{3}-\\d{2}-\\d{4}(?:$|[._+-])',
    '\\+49(?:[._-]?\\d){7,13}(?:$|[._+-])',
    '(?:^|[A-Za-z._+-])0049(?:[._-]?\\d){7,13}(?:$|[._+-])',
    '(?:^|[A-Za-z._+-])01[567]\\d(?:[._-]?\\d){6,9}(?:$|[._+-])',
    '(?:^|[A-Za-z._+-])0[2-9]\\d{1,3}[._-]\\d(?:[._-]?\\d){3,9}(?:$|[._+-])',
    '\\+\\d{1,3}[._-]\\d{1,5}[._-]\\d(?:[._-]?\\d){3,9}(?:$|[._+-])',
    '(?:^|[._+-])1?\\d{10}(?:$|[._+-])',
  ].join('|')
);

export function isStrictSafeContactEmail(email) {
  if (typeof email !== 'string') return false;
  const trimmed = email.trim();
  if (!trimmed || trimmed !== email) return false;
  if (!STRICT_SINGLE_EMAIL_RE.test(trimmed)) return false;
  const atIdx = trimmed.indexOf('@');
  const localPart = atIdx > 0 ? trimmed.slice(0, atIdx) : '';
  const domainPart = atIdx > 0 ? trimmed.slice(atIdx + 1) : '';
  if (!localPart || !domainPart) return false;
  if (LOCAL_PART_EMBEDDED_PHONE_RE.test(localPart)) return false;
  if (redactSensitiveSnippets(localPart) !== localPart) return false;
  if (redactSensitiveSnippets(domainPart) !== domainPart) return false;
  return true;
}

export function isStrictWinAnsi(text) {
  if (typeof text !== 'string') return false;
  for (const ch of text) {
    const code = ch.codePointAt(0);
    const inAscii = code >= 0x20 && code <= 0x7e;
    const inLatin1 = code >= 0xa0 && code <= 0xff;
    if (!inAscii && !inLatin1 && !EXTRA_WINANSI_CODES.has(code)) {
      return false;
    }
  }
  return true;
}

function estimateBase64Bytes(base64Body) {
  const clean = base64Body.replace(/[\r\n]/g, '');
  let padding = 0;
  if (clean.endsWith('==')) padding = 2;
  else if (clean.endsWith('=')) padding = 1;
  return Math.max(0, Math.floor((clean.length * 3) / 4) - padding);
}

export function validateBrandConfig(input) {
  const src = input && typeof input === 'object' && !Array.isArray(input) ? input : {};
  const errors = [];
  const strFields = [
    ['agencyName', true],
    ['clientName', false],
    ['projectTitle', false],
    ['auditorName', true],
    ['contactEmail', false],
    ['reportNotes', false],
  ];

  const normalized = {};
  for (const [key, required] of strFields) {
    const raw = src[key] !== undefined && src[key] !== null ? src[key] : DEFAULT_BRAND_CONFIG[key];
    if (typeof raw !== 'string') {
      errors.push(`BLOCKED: ${key} must be a string.`);
      normalized[key] = '';
      continue;
    }
    const trimmed = raw.trim();
    const maxLen = FIELD_LIMITS[key];
    if (required && trimmed.length === 0) {
      errors.push(`BLOCKED: ${key} is required and cannot be empty.`);
    } else if (trimmed.length > maxLen) {
      errors.push(`BLOCKED: ${key} exceeds maximum length of ${maxLen} characters (got ${trimmed.length}).`);
    } else if (!isStrictWinAnsi(trimmed)) {
      errors.push(`BLOCKED: ${key} contains unsupported non-WinAnsi characters (Latin-1/ASCII/German umlauts only).`);
    }
    normalized[key] = trimmed;
  }

  if (normalized.contactEmail && !isStrictSafeContactEmail(normalized.contactEmail)) {
    errors.push(
      'BLOCKED: contactEmail must be a single valid email address without spaces, multiple addresses, or embedded phone/SSN PII.'
    );
  }

  for (const colorKey of ['primaryColor', 'accentColor']) {
    const rawColor =
      src[colorKey] !== undefined && src[colorKey] !== null ? src[colorKey] : DEFAULT_BRAND_CONFIG[colorKey];
    if (typeof rawColor !== 'string') {
      errors.push(`BLOCKED: ${colorKey} must be a 6-digit hex color string (#RRGGBB).`);
      normalized[colorKey] = DEFAULT_BRAND_CONFIG[colorKey];
      continue;
    }
    const trimmedColor = rawColor.trim();
    if (!HEX_COLOR_RE.test(trimmedColor)) {
      errors.push(`BLOCKED: ${colorKey} must be a strict 6-digit hex color (#RRGGBB), got "${trimmedColor}".`);
      normalized[colorKey] = DEFAULT_BRAND_CONFIG[colorKey];
    } else {
      normalized[colorKey] = trimmedColor.toUpperCase();
    }
  }

  normalized.reportLang = normalizeLang(src.reportLang || DEFAULT_BRAND_CONFIG.reportLang);

  const rawLogoInput = src.logoDataUrl !== undefined && src.logoDataUrl !== null ? src.logoDataUrl : '';
  if (typeof rawLogoInput !== 'string') {
    errors.push('BLOCKED: logoDataUrl must be a string.');
    normalized.logoDataUrl = '';
  } else {
    const rawLogo = rawLogoInput.trim();
    if (rawLogo.length > 0) {
      const match = LOGO_DATA_URL_RE.exec(rawLogo);
      if (!match) {
        errors.push('BLOCKED: logoDataUrl must be a base64 PNG or JPEG data URL.');
      } else {
        const byteSize = estimateBase64Bytes(match[2]);
        if (byteSize === 0) {
          errors.push('BLOCKED: logoDataUrl contains empty image payload.');
        } else if (byteSize > FIELD_LIMITS.logoMaxBytes) {
          errors.push(
            `BLOCKED: logoDataUrl exceeds 250 KB limit (${byteSize} bytes > ${FIELD_LIMITS.logoMaxBytes} bytes).`
          );
        }
      }
    }
    normalized.logoDataUrl = rawLogo;
  }

  return {
    ok: errors.length === 0,
    status: errors.length === 0 ? 'VALID' : 'BLOCKED',
    errors,
    normalized,
  };
}

export function safeScalarString(value, fallback = '') {
  if (typeof value === 'string') return value.trim();
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  return fallback;
}

function safeNumberOrNull(value) {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && value.trim() !== '') {
    const n = Number(value);
    if (Number.isFinite(n)) return n;
  }
  return null;
}

function isValidHttpUrl(val) {
  const s = safeScalarString(val);
  if (!HTTP_URL_RE.test(s)) return false;
  try {
    const parsed = new URL(s);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

function normalizeInteractiveControl(raw, idx) {
  const c = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const hrefRaw = safeScalarString(c.href || c.url);
  const rawHrefInput = c.rawHref !== undefined && c.rawHref !== null ? safeScalarString(c.rawHref) : hrefRaw;
  const isMailtoOrTel = Boolean(c.isExternalMailtoOrTel) || /^(?:mailto|tel)\s*:/i.test(hrefRaw);
  return {
    tag: safeScalarString(c.tag, 'a').toLowerCase(),
    text: redactSensitiveSnippets(safeScalarString(c.text || c.label, `Control #${idx + 1}`)),
    href: redactUrlSensitiveQuery(hrefRaw),
    rawHref: redactUrlSensitiveQuery(rawHrefInput),
    isPlaceholderHref: Boolean(c.isPlaceholderHref),
    zone: safeScalarString(c.zone, 'main').toLowerCase(),
    visible: typeof c.visible === 'boolean' ? c.visible : true,
    hiddenReason: safeScalarString(c.hiddenReason),
    fontSizePx: safeNumberOrNull(c.fontSizePx),
    fontWeight: safeNumberOrNull(c.fontWeight),
    contrastRatio: safeNumberOrNull(c.contrastRatio),
    inCollapsedDetails: Boolean(c.inCollapsedDetails),
    requiresLoginHint: Boolean(c.requiresLoginHint),
    isExternalMailtoOrTel: isMailtoOrTel,
  };
}

function normalizeFormRecord(raw) {
  const f = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  return {
    action: redactUrlSensitiveQuery(safeScalarString(f.action)),
    fieldCount: safeNumberOrNull(f.fieldCount) ?? 0,
    hasNameField: Boolean(f.hasNameField),
    hasContractIdField: Boolean(f.hasContractIdField),
    hasEmailField: Boolean(f.hasEmailField),
    hasReasonRequiredField: Boolean(f.hasReasonRequiredField),
    hasCancellationTypeField: Boolean(f.hasCancellationTypeField),
    hasEffectiveDateField: Boolean(f.hasEffectiveDateField),
    submitLabels: Array.isArray(f.submitLabels)
      ? f.submitLabels.map((s) => redactSensitiveSnippets(safeScalarString(s))).filter(Boolean)
      : [],
    visible: typeof f.visible === 'boolean' ? f.visible : true,
  };
}

function normalizeHiddenDisclosure(raw) {
  const h = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  return {
    kind: safeScalarString(h.kind, 'hidden').toLowerCase(),
    zone: safeScalarString(h.zone, 'main').toLowerCase(),
    snippet: redactSensitiveSnippets(safeScalarString(h.snippet || h.text)),
    contrastRatio: safeNumberOrNull(h.contrastRatio),
  };
}

function normalizeDarkPatternSignal(raw) {
  const d = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  return {
    kind: safeScalarString(d.kind, 'retention_offer').toLowerCase(),
    zone: safeScalarString(d.zone, 'main').toLowerCase(),
    snippet: redactSensitiveSnippets(safeScalarString(d.snippet || d.text)),
  };
}

function normalizePageRecord(rawPage, idx) {
  const p = rawPage && typeof rawPage === 'object' && !Array.isArray(rawPage) ? rawPage : {};
  const fetchStatus = safeNumberOrNull(p.fetchStatus);
  return {
    pageId: redactSensitiveSnippets(safeScalarString(p.pageId || p.id, `page-${idx + 1}`)),
    url: redactUrlSensitiveQuery(safeScalarString(p.url)),
    title: redactSensitiveSnippets(safeScalarString(p.title, `Storefront Page #${idx + 1}`)),
    scannedAt: safeScalarString(p.scannedAt, new Date().toISOString()),
    pageLang: safeScalarString(p.pageLang, 'en'),
    pageRole: safeScalarString(p.pageRole, ''),
    visibleBodyText: redactSensitiveSnippets(safeScalarString(p.visibleBodyText ?? p.bodyText)),
    headerFooterText: redactSensitiveSnippets(safeScalarString(p.headerFooterText ?? p.footerText)),
    interactiveControls: Array.isArray(p.interactiveControls)
      ? p.interactiveControls.map(normalizeInteractiveControl)
      : [],
    forms: Array.isArray(p.forms) ? p.forms.map(normalizeFormRecord) : [],
    hiddenDisclosures: Array.isArray(p.hiddenDisclosures) ? p.hiddenDisclosures.map(normalizeHiddenDisclosure) : [],
    darkPatternSignals: Array.isArray(p.darkPatternSignals) ? p.darkPatternSignals.map(normalizeDarkPatternSignal) : [],
    scripts: Array.isArray(p.scripts)
      ? p.scripts.map((s) => redactUrlSensitiveQuery(safeScalarString(s))).filter(Boolean)
      : [],
    fetchStatus,
    fetchFailed: Boolean(p.fetchFailed) || (fetchStatus !== null && (fetchStatus >= 400 || fetchStatus === 0)),
  };
}

export function validateWithdrawBatchInput(rawInput) {
  if (!rawInput || typeof rawInput !== 'object' || Array.isArray(rawInput)) {
    return {
      ok: false,
      errors: ['Invalid JSON payload: expected an object with a valid http(s) url or a non-empty pages array.'],
      normalized: null,
    };
  }
  if (Object.keys(rawInput).length === 0) {
    return {
      ok: false,
      errors: ['Invalid JSON payload: empty object {} is rejected.'],
      normalized: null,
    };
  }

  const errors = [];
  const hasPagesProp = Object.prototype.hasOwnProperty.call(rawInput, 'pages');
  let rawPages = [];

  if (hasPagesProp) {
    if (!Array.isArray(rawInput.pages) || rawInput.pages.length === 0) {
      errors.push('Invalid JSON payload: "pages" must be a non-empty array of scanned page payloads.');
    } else {
      rawPages = rawInput.pages;
    }
  } else if (!isValidHttpUrl(rawInput.url)) {
    errors.push('Invalid JSON payload: missing valid http(s) "url" (or non-empty "pages" array).');
  } else {
    rawPages = [rawInput];
  }

  if (errors.length === 0) {
    rawPages.forEach((pg, idx) => {
      if (!pg || typeof pg !== 'object' || Array.isArray(pg)) {
        errors.push(`Page #${idx + 1} must be an object.`);
      } else if (!isValidHttpUrl(pg.url)) {
        errors.push(`Page #${idx + 1} must contain a valid http(s) "url".`);
      }
    });
  }

  if (errors.length > 0) {
    return { ok: false, errors, normalized: null };
  }
  return { ok: true, errors: [], normalized: normalizeWithdrawBatch(rawInput) };
}

export function normalizeWithdrawBatch(rawInput) {
  const src = rawInput && typeof rawInput === 'object' && !Array.isArray(rawInput) ? rawInput : {};
  const rawPages =
    Array.isArray(src.pages) && src.pages.length > 0
      ? src.pages
      : src.url || src.title || src.visibleBodyText || src.bodyText
        ? [src]
        : [];
  const pages = rawPages.map((p, idx) => normalizePageRecord(p, idx));
  return {
    batchName: redactSensitiveSnippets(safeScalarString(src.batchName, pages[0]?.title || 'EU Withdrawal & Cancellation Audit')),
    auditedAt: safeScalarString(src.auditedAt, new Date().toISOString()),
    reportLang: normalizeLang(src.reportLang || 'en'),
    pages,
  };
}

export function buildWithdrawDossier(snapshotOrDossier, brandInput, options = {}) {
  const brandCheck = validateBrandConfig(brandInput || snapshotOrDossier?.brand || DEFAULT_BRAND_CONFIG);
  const brand = brandCheck.ok ? brandCheck.normalized : { ...DEFAULT_BRAND_CONFIG };
  const lang = normalizeLang(options.lang || brand.reportLang || snapshotOrDossier?.reportLang || 'en');

  const alreadyAnalyzed =
    snapshotOrDossier &&
    typeof snapshotOrDossier === 'object' &&
    snapshotOrDossier.summary &&
    Array.isArray(snapshotOrDossier.pages) &&
    Array.isArray(snapshotOrDossier.findings) &&
    snapshotOrDossier.pages.every((p) => typeof p.pageScore === 'number') &&
    snapshotOrDossier.reportLang === lang;

  const analysis = alreadyAnalyzed
    ? snapshotOrDossier
    : analyzeWithdrawBatch(normalizeWithdrawBatch(snapshotOrDossier), {
        lang,
        auditedAt: options.auditedAt || snapshotOrDossier?.auditedAt,
      });

  const primaryUrl = analysis.pages[0]?.url || '';
  const primaryHost = normalizeHostname(primaryUrl);
  const generatedAt = safeScalarString(options.generatedAt || snapshotOrDossier?.generatedAt, new Date().toISOString());

  return {
    schemaVersion: '1.0.1',
    product: PRODUCT_NAME,
    version: PRODUCT_VERSION,
    generatedAt,
    dictionaryUpdatedAt: DICTIONARY_UPDATED_AT,
    reportLang: lang,
    batchName: analysis.batchName,
    targetUrl: primaryUrl,
    targetHost: primaryHost,
    brand: { ...brand, reportLang: lang },
    summary: analysis.summary,
    totals: analysis.summary,
    score: analysis.score,
    grade: analysis.grade,
    pages: analysis.pages,
    findings: analysis.findings,
    signals: analysis.signals,
    ruleDbMeta: WITHDRAW_RULE_DB.meta,
    statutoryNotice: STATUTORY_NOTICE,
    scopeDisclaimer: SCOPE_DISCLAIMER[lang],
    regulatoryProfiles: REGULATORY_REFERENCE_PROFILES,
    analyzerMeta: WITHDRAW_ANALYZER_META,
  };
}

function canonicalizeValue(val) {
  if (val === null || typeof val !== 'object') return val;
  if (Array.isArray(val)) return val.map(canonicalizeValue);
  const out = {};
  for (const k of Object.keys(val).sort()) {
    if (k === 'fingerprintSha256' || k === 'effectiveSha256') continue;
    if (val[k] !== undefined) out[k] = canonicalizeValue(val[k]);
  }
  return out;
}

export async function computeDossierSha256(dossier) {
  const canonicalJson = JSON.stringify(canonicalizeValue(dossier));
  const bytes = new TextEncoder().encode(canonicalJson);
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('Web Crypto subtle.digest is required for SHA-256 fingerprinting.');
  }
  const digest = await subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function sliceDossierForTier(dossier, capabilities = {}) {
  const pages = Array.isArray(dossier?.pages) ? dossier.pages : [];
  const findings = Array.isArray(dossier?.findings) ? dossier.findings : [];
  const allowUnlimited = Boolean(capabilities.allowUnlimitedBatch);
  const allowFullRegister = Boolean(capabilities.allowFullRegister);
  const maxPages = allowUnlimited ? pages.length : Math.max(1, Number(capabilities.maxPdfPages) || FREE_PAGE_CAP);
  const includedPages = allowUnlimited ? pages : pages.slice(0, maxPages);
  const includedPageIds = new Set(includedPages.map((p) => p.pageId));
  const eligibleFindings = allowUnlimited ? findings : findings.filter((f) => includedPageIds.has(f.pageId));
  const maxFindings = allowFullRegister
    ? eligibleFindings.length
    : Math.max(1, Number(capabilities.maxPdfFindings) || FREE_FINDING_CAP);
  const includedFindings = allowFullRegister ? eligibleFindings : eligibleFindings.slice(0, maxFindings);
  return { includedPages, includedFindings };
}

export const validateBatchSnapshotInput = validateWithdrawBatchInput;
export const normalizeBatchSnapshot = normalizeWithdrawBatch;
