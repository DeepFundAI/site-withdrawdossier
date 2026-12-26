/**
 * WithdrawDossier Local v1.0.1 -- Deterministic Offline EU Art. 11a / Section 356a BGB /
 * Section 312k BGB DOM & Entry-Point Reachability Analyzer + Full-Chain PII Scrubber.
 * Pure ES Module (zero DOM dependencies, zero network calls, 100% ASCII source).
 */
import {
  DICTIONARY_UPDATED_AT,
  PLATFORM_SIGNATURES,
  PRODUCT_VERSION,
  REGULATORY_REFERENCE_PROFILES,
  RULE_MAP,
  getLocalizedRule,
  normalizeLang,
} from './withdraw-rule-db.js';

export const WITHDRAW_ANALYZER_META = Object.freeze({
  engine: 'withdrawdossier-deterministic-engine',
  version: PRODUCT_VERSION,
  dictionaryUpdatedAt: DICTIONARY_UPDATED_AT,
});

const LOOPBACK_HOSTS = new Set([
  ['local', 'host'].join(''),
  [127, 0, 0, 1].join('.'),
  '::1',
  '[::1]',
]);

export function isLoopbackUrl(urlStr) {
  try {
    const parsed = new URL(String(urlStr || ''));
    return LOOPBACK_HOSTS.has(parsed.hostname.toLowerCase());
  } catch {
    return false;
  }
}

// --- Full-Chain PII Redaction (preserves statutory dates 2026-06-19, 2022-07-01, EU 2023/2673, 64-hex SHA-256) ---
const SHA64_RE = /\b[0-9a-f]{64}\b/gi;
const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const ENCODED_EMAIL_RE = /[A-Za-z0-9._%+-]+%40[A-Za-z0-9.-]+\.[A-Za-z]{2,}/gi;
const SSN_DASHED_RE = /(?<![A-Za-z0-9-])(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?![A-Za-z0-9-])/g;
const SSN_SPACED_RE = /\b(?!000|666|9\d\d)\d{3}\s+(?!00)\d{2}\s+(?!0000)\d{4}\b/g;
const US_PHONE_RE =
  /(?<![A-Za-z0-9-])(?:\+1(?:[\s.-]?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}|\d{10})|\(\d{3}\)\s?\d{3}[\s.-]\d{4}|\d{3}[\s.-]\d{3}[\s.-]\d{4})(?![A-Za-z0-9-])/g;
const DE_PHONE_RE =
  /(?:(?<![0-9])\+49(?:[\s./_-]?\(?\d{2,5}\)?[\s./_-]?\d{3,8}(?:[\s./_-]?\d{1,6})?|[\s./_-]?\d{7,12})|(?<![A-Za-z0-9-])(?:0049[\s./_-]?\(?\d{2,5}\)?[\s./_-]?\d{3,8}(?:[\s./_-]?\d{1,6})?|01[567]\d[\s./_-]\d{3,9}(?:[\s./_-]\d{1,6})?|0[2-9]\d{1,3}[\s./_-]\d{4,9}(?:[\s./_-]\d{1,5})?))(?![A-Za-z0-9-])/g;
const DOB_CONTEXT_RE =
  /\b(?:dob|date\s+of\s+birth|geburtsdatum|geb\.?\s*am)\s*[:=#-]?\s*(?:\d{1,2}[./-]\d{1,2}[./-]\d{2,4}|\d{4}-\d{2}-\d{2}|[A-Za-z]{3,9}\s+\d{1,2},?\s+\d{4})/gi;
const IBAN_RE = /\b[A-Z]{2}\d{2}[\s-]?(?:[A-Z0-9]{4}[\s-]?){3,6}[A-Z0-9]{1,4}\b/g;

export function redactSensitiveSnippets(input) {
  if (input === null || input === undefined) return '';
  let text = String(input);
  if (!text) return '';

  const preserved = [];
  text = text.replace(SHA64_RE, (match) => {
    const token = `__PRESERVE_SHA_${preserved.length}__`;
    preserved.push(match);
    return token;
  });

  text = text
    .replace(ENCODED_EMAIL_RE, '[REDACTED_EMAIL]')
    .replace(EMAIL_RE, '[REDACTED_EMAIL]')
    .replace(SSN_DASHED_RE, '[REDACTED_SSN]')
    .replace(SSN_SPACED_RE, '[REDACTED_SSN]')
    .replace(IBAN_RE, '[REDACTED_IBAN]')
    .replace(DOB_CONTEXT_RE, '[REDACTED_DOB]')
    .replace(US_PHONE_RE, '[REDACTED_PHONE]')
    .replace(DE_PHONE_RE, '[REDACTED_PHONE]');

  for (let i = 0; i < preserved.length; i += 1) {
    text = text.replace(`__PRESERVE_SHA_${i}__`, preserved[i]);
  }
  return text;
}

export function redactUrlSensitiveQuery(rawUrl) {
  const s = String(rawUrl || '').trim();
  if (!s) return '';
  if (/^(?:javascript|data|vbscript|mailto|tel)\s*:/i.test(s)) {
    if (/^(?:mailto|tel)\s*:/i.test(s)) {
      return `${s.split(':')[0].toLowerCase()}:[REDACTED]`;
    }
    return s;
  }
  try {
    const u = new URL(s);
    const cleanPath = redactSensitiveSnippets(decodeURIComponent(u.pathname));
    const params = [];
    for (const [k, v] of u.searchParams.entries()) {
      const lk = k.toLowerCase();
      const sensitiveKey = /(email|mail|phone|tel|ssn|iban|dob|token|auth|key|pass|user|name|order|kunde|vertrag)/i.test(lk);
      params.push(`${k}=${sensitiveKey ? '[REDACTED]' : redactSensitiveSnippets(v)}`);
    }
    const qs = params.length > 0 ? `?${params.join('&')}` : '';
    const hash = u.hash ? `#${redactSensitiveSnippets(u.hash.slice(1))}` : '';
    return `${u.origin}${cleanPath}${qs}${hash}`;
  } catch {
    return redactSensitiveSnippets(s);
  }
}

// --- Statutory & Adversarial Matchers ---
const UNAMBIGUOUS_WITHDRAWAL_RE =
  /\b(?:vertrag\s+widerrufen|vertr\u00e4ge\s+widerrufen|vertr\u00e4ge\s+hier\s+widerrufen|hier\s+widerrufen|widerruf\s+erkl\u00e4ren|bestellung\s+widerrufen|widerrufsbutton|widerrufsfunktion|withdraw\s+from\s+contract(?:\s+here)?|withdraw\s+here|exercise\s+right\s+of\s+withdrawal|contract\s+withdrawal)\b/i;

const UNAMBIGUOUS_CANCELLATION_RE =
  /\b(?:vertr\u00e4ge\s+hier\s+k\u00fcndigen|vertrag\s+hier\s+k\u00fcndigen|vertrag\s+k\u00fcndigen|hier\s+k\u00fcndigen|abo\s+hier\s+k\u00fcndigen|abo\s+k\u00fcndigen|mitgliedschaft\s+k\u00fcndigen|cancel\s+contracts?\s+here|cancel\s+contract|cancel\s+subscription(?:\s+here)?|terminate\s+contract\s+here)\b/i;

const WITHDRAWAL_CONFIRM_SUBMIT_RE =
  /\b(?:widerruf\s+best\u00e4tigen|widerruf\s+verbindlich\s+absenden|widerruf\s+absenden|confirm\s+withdrawal|submit\s+withdrawal)\b/i;

const CANCELLATION_CONFIRM_SUBMIT_RE =
  /\b(?:jetzt\s+k\u00fcndigen|k\u00fcndigung\s+best\u00e4tigen|verbindlich\s+k\u00fcndigen|cancel\s+now|confirm\s+cancellation)\b/i;

const VAGUE_WITHDRAWAL_LABEL_RE =
  /^(?:hilfe|kontakt|retoure|retouren|r\u00fcckgabe|support|kundenservice|service|faq|returns?|help|contact|customer\s+service|help\s*&\s*returns?|hilfe\s*&\s*retoure|kontakt\s*&\s*hilfe)$/i;

const WITHDRAWAL_OR_RETURN_HREF_RE =
  /(?:widerruf|withdraw|retour|return|cancel|k(?:u|\u00fc|ue)ndig|storno|revocation)/i;

const LOGIN_HREF_RE =
  /(?:\/(?:login|signin|sign-in|anmelden|einloggen|auth|sso)(?:[/?#]|$)|\/(?:account|konto|my-account|mein-konto)\/(?:login|signin|anmelden)|(?:redirect|returnUrl|next)=[^&]*(?:login|signin|anmelden))/i;

const LOGIN_TEXT_BARRIER_RE =
  /(?:bitte\s+(?:melden\s+sie\s+sich\s+an|loggen\s+sie\s+sich\s+ein|einloggen)|login\s+(?:required|erforderlich)|please\s+(?:log\s*in|sign\s*in)\s+to\s+(?:withdraw|cancel)|anmeldung\s+erforderlich|nur\s+f\u00fcr\s+angemeldete\s+kunden)/i;

const LOGIN_EXEMPTION_RE =
  /(?:ohne\s+(?:anmeldung|login|kundenkonto)|kein\s+login\s+erforderlich|no\s+login\s+required|without\s+(?:logging|signing)\s+in|guest\s+access)/i;

const SUBSCRIPTION_CUE_RE =
  /(?:\b(?:abo|abonnement|mitgliedschaft|laufzeitvertrag|dauerschuldverh\u00e4ltnis|jahresabo|monatsabo|subscription|membership|recurring\s+(?:plan|billing|payment)|auto-?renew(?:al)?|monatlich|pro\s+monat|billed\s+monthly|annual\s+plan)\b|\/\s*(?:monat|month|mo\b|jahr|year)\b)/i;

const MIXED_FLOW_LABEL_RE =
  /(?:widerruf(?:en)?\s*(?:\/|&|oder|und|or|and)\s*k\u00fcndig(?:en|ung)|k\u00fcndig(?:en|ung)\s*(?:\/|&|oder|und|or|and)\s*widerruf(?:en)?|withdraw(?:al)?\s*(?:\/|&|or|and)\s*cancel(?:lation)?|cancel(?:lation)?\s*(?:\/|&|or|and)\s*withdraw(?:al)?)/i;

const OFFER_BARRIER_TEXT_RE =
  /(?:sind\s+sie\s+sicher,\s*dass\s+sie\s+auf\s+\d+%|no\s+thanks,\s*i\s+(?:hate|don't\s+want)\s+saving|bleibeangebot|stay\s+for\s+\d+%\s+off)/i;

const PHONE_BARRIER_TEXT_RE =
  /(?:rufen\s+sie\s+(?:unsere\s+)?hotline\s+an,\s*um\s+zu\s+(?:k\u00fcndigen|widerrufen)|call\s+(?:us|our\s+hotline)\s+to\s+(?:complete\s+)?(?:cancel|withdraw)|k\u00fcndigung\s+nur\s+telefonisch|nur\s+im\s+live-?chat\s+k\u00fcndigbar)/i;

const RETENTION_BARRIER_TEXT_RE = new RegExp(
  `${OFFER_BARRIER_TEXT_RE.source}|${PHONE_BARRIER_TEXT_RE.source}`,
  'i'
);

const PHONE_EXEMPTION_RE =
  /(?:kein\s+anruf\s+erforderlich|keine\s+hotline\s+(?:n\u00f6tig|erforderlich)|anruf\s+(?:ist\s+)?nicht\s+(?:erforderlich|n\u00f6tig|notwendig)|rufen\s+sie\s+(?:uns\s+)?nicht(?:\s+erst)?\s+.*hotline|nicht\s+(?:erst\s+)?(?:unsere\s+hotline\s+)?anrufen|ohne\s+(?:anruf|telefon|telefonat|hotline|live-?chat)|no\s+(?:phone\s+)?calls?\s+(?:is\s+|are\s+)?(?:required|needed|necessary)|do\s+not\s+(?:need\s+to\s+|have\s+to\s+)?call|don't\s+(?:need\s+to\s+|have\s+to\s+)?call|no\s+hotline\s+(?:needed|required)|without\s+(?:calling|a\s+phone\s+call|phone|hotline))/i;

const OFFER_EXEMPTION_RE =
  /(?:kein\s+bleibeangebot|keine\s+bleibeangebote|ohne\s+bleibeangebot|no\s+retention\s+offer|without\s+(?:a\s+)?retention\s+offer)/i;

const RETENTION_EXEMPTION_RE = new RegExp(
  `${PHONE_EXEMPTION_RE.source}|${OFFER_EXEMPTION_RE.source}`,
  'i'
);

const PHONE_SIGNAL_POSITIVE_RE =
  /(?:rufen\s+sie\s+(?:unsere\s+)?hotline\s+an|call\s+(?:us|our\s+hotline)|nur\s+telefonisch|nur\s+im\s+live-?chat|hotline\s+call\s+required)/i;

const OFFER_SIGNAL_POSITIVE_RE =
  /(?:bleibeangebot|treuerabatt|monate\s+gratis|stay\s+for\s+\d+%|rabatt\s+verzichten|\d+%\s+off\s+to\s+stay|vorteile\s+verlieren|no\s+thanks,\s*i\s+(?:hate|don't\s+want|prefer))/i;

const MANDATORY_REASON_TEXT_RE =
  /(?:widerrufsgrund\s*\*|grund\s+(?:f\u00fcr\s+(?:den\s+)?widerruf\s+)?\((?:pflichtfeld|erforderlich)\)|reason\s+for\s+withdrawal\s*\(required\)|please\s+select\s+a\s+mandatory\s+reason|bitte\s+geben\s+sie\s+zwingend\s+einen\s+grund\s+an)/i;

const MANDATORY_REASON_EXEMPTION_RE =
  /(?:ohne\s+angabe\s+von\s+gr\u00fcnden|grund\s+(?:optional|freiwillig)|no\s+reason\s+required|reason\s+is\s+optional)/i;

const RECEIPT_NOTICE_RE =
  /(?:dauerhafte[rn]?\s+datentr\u00e4ger|eingangsbest\u00e4tigung|best\u00e4tigung\s+per\s+e-?mail|per\s+e-?mail\s+best\u00e4tigt|durable\s+medium|email\s+(?:receipt|confirmation)|confirmation\s+(?:by\s+)?e-?mail|unverz\u00fcglich.*best\u00e4tigung|immediate\s+(?:electronic\s+)?acknowledg(?:e)?ment)/i;

const MAILTO_OR_TEL_RE = /^(?:mailto|tel)\s*:/i;
const PLACEHOLDER_HREF_RE = /^(?:$|#.*|javascript\s*:.*|about:blank$|void\s*\(.*)/i;

function splitClauses(text) {
  return String(text || '')
    .split(/(?:[\r\n.;!?|]+|,\s*(?:aber|jedoch|allerdings|but|however)\b)/i)
    .map((s) => s.trim())
    .filter(Boolean);
}

function findUnexemptedMatch(text, violationRe, exemptRe) {
  const clauses = splitClauses(text);
  for (const clause of clauses) {
    if (exemptRe && exemptRe.test(clause)) continue;
    const m = violationRe.exec(clause);
    if (m) return { clause, match: m[0] };
  }
  return null;
}

export function isDarkPatternSignalExempted(sig) {
  if (!sig || typeof sig !== 'object') return true;
  const kind = String(sig.kind || '').trim().toLowerCase();
  const snippet = String(sig.snippet || '').trim();
  if (!['retention_offer', 'confirmshaming', 'phone_only'].includes(kind)) return false;
  // Real tel: control signals are never text-exempted
  if (kind === 'phone_only' && /(?:^|[\s(])tel\s*:/i.test(snippet)) return false;
  if (!snippet) return false;
  const clauses = splitClauses(snippet);
  if (clauses.length === 0) return false;
  const exemptRe = kind === 'phone_only' ? PHONE_EXEMPTION_RE : OFFER_EXEMPTION_RE;
  const hasAnyExemption = clauses.some((clause) => exemptRe.test(clause));
  if (!hasAnyExemption) return false;
  const hasUnexemptedPositive = clauses.some((clause) => {
    const unexemptedPhone =
      !PHONE_EXEMPTION_RE.test(clause) &&
      (PHONE_BARRIER_TEXT_RE.test(clause) || (kind === 'phone_only' && PHONE_SIGNAL_POSITIVE_RE.test(clause)));
    const unexemptedOffer =
      !OFFER_EXEMPTION_RE.test(clause) &&
      (OFFER_BARRIER_TEXT_RE.test(clause) || (kind !== 'phone_only' && OFFER_SIGNAL_POSITIVE_RE.test(clause)));
    return unexemptedPhone || unexemptedOffer;
  });
  return !hasUnexemptedPositive;
}

export function isPlaceholderAnchorControl(ctrl) {
  if (!ctrl || typeof ctrl !== 'object') return false;
  const tag = String(ctrl.tag || '').trim().toLowerCase();
  if (tag !== 'a') return false;
  if (ctrl.isPlaceholderHref === true) return true;
  const hasRaw = ctrl.rawHref !== undefined && ctrl.rawHref !== null;
  const rawHref = hasRaw ? String(ctrl.rawHref).trim() : String(ctrl.href ?? '').trim();
  const href = String(ctrl.href ?? '').trim();
  if (PLACEHOLDER_HREF_RE.test(rawHref)) return true;
  if (!href || PLACEHOLDER_HREF_RE.test(href)) return true;
  return false;
}

export function isControlEffectivelyVisible(ctrl) {
  if (!ctrl || typeof ctrl !== 'object') return false;
  if (ctrl.visible === false) return false;
  if (ctrl.inCollapsedDetails === true) return false;
  if (ctrl.hiddenReason && String(ctrl.hiddenReason).trim() !== '') return false;
  return true;
}

export function isControlWithdrawalOrCancelRelated(ctrl) {
  if (!ctrl || typeof ctrl !== 'object') return false;
  const txt = String(ctrl.text || '');
  const href = String(ctrl.href || '');
  return (
    UNAMBIGUOUS_WITHDRAWAL_RE.test(txt) ||
    UNAMBIGUOUS_CANCELLATION_RE.test(txt) ||
    WITHDRAWAL_CONFIRM_SUBMIT_RE.test(txt) ||
    CANCELLATION_CONFIRM_SUBMIT_RE.test(txt) ||
    MIXED_FLOW_LABEL_RE.test(txt) ||
    WITHDRAWAL_OR_RETURN_HREF_RE.test(href)
  );
}

export function evaluateControlProminence(ctrl) {
  const issues = [];
  if (!isControlEffectivelyVisible(ctrl)) {
    const reason = ctrl.inCollapsedDetails
      ? 'collapsed <details>'
      : ctrl.hiddenReason || 'visible=false';
    issues.push(`hidden (${reason})`);
  }
  const sizePx = typeof ctrl.fontSizePx === 'number' && Number.isFinite(ctrl.fontSizePx) ? ctrl.fontSizePx : null;
  const weight = typeof ctrl.fontWeight === 'number' && Number.isFinite(ctrl.fontWeight) ? ctrl.fontWeight : 400;
  const contrast = typeof ctrl.contrastRatio === 'number' && Number.isFinite(ctrl.contrastRatio) ? ctrl.contrastRatio : null;

  if (sizePx !== null && sizePx < 11) {
    issues.push(`fontSize=${sizePx}px (<11px)`);
  }
  const isLarge = sizePx !== null && (sizePx >= 24 || (sizePx >= 18.66 && weight >= 700));
  const minContrast = isLarge ? 3.0 : 4.5;
  if (contrast !== null && contrast < minContrast) {
    issues.push(`contrast=${contrast.toFixed(2)}:1 (<${minContrast.toFixed(1)}:1)`);
  }
  return { ok: issues.length === 0, issues };
}

export function classifyWithdrawPageRole(page) {
  const explicit = String(page?.pageRole || '').trim().toLowerCase();
  if (['storefront', 'withdrawal_form', 'cancellation_form', 'account_or_checkout'].includes(explicit)) {
    return explicit;
  }
  const url = String(page?.url || '').toLowerCase();
  const title = String(page?.title || '').toLowerCase();
  const forms = Array.isArray(page?.forms) ? page.forms : [];
  if (/(?:widerruf|withdraw)/.test(url) || (forms.length > 0 && /(?:widerruf|withdraw)/.test(title))) {
    return 'withdrawal_form';
  }
  if (/(?:k(?:u|\u00fc|ue)ndig|cancel)/.test(url) || (forms.length > 0 && /(?:k(?:u|\u00fc|ue)ndig|cancel)/.test(title))) {
    return 'cancellation_form';
  }
  if (/(?:checkout|cart|warenkorb|kasse|account|konto|mein-konto)/.test(url)) {
    return 'account_or_checkout';
  }
  return 'storefront';
}

function detectPagePlatforms(page) {
  const haystack = [
    String(page?.url || ''),
    String(page?.visibleBodyText || page?.bodyText || ''),
    String(page?.headerFooterText || ''),
    ...(Array.isArray(page?.scripts) ? page.scripts : []),
  ].join('\n');
  const hits = [];
  for (const sig of PLATFORM_SIGNATURES) {
    if (sig.pattern.test(haystack)) {
      hits.push({ id: sig.id, name: sig.name, category: sig.category });
    }
  }
  return hits;
}

function makeFinding(ruleId, page, pageNumber, evidence, lang = 'en') {
  const loc = getLocalizedRule(ruleId, lang);
  const raw = RULE_MAP[ruleId];
  return {
    id: `${raw.code}-P${pageNumber}`,
    code: raw.code,
    ruleId: raw.ruleId,
    severity: raw.severity,
    category: raw.category,
    pageId: page.pageId || `page-${pageNumber}`,
    pageNumber,
    pageTitle: redactSensitiveSnippets(page.title || `Page #${pageNumber}`),
    pageUrl: redactUrlSensitiveQuery(page.url || ''),
    title: loc.title,
    titleEn: raw.title.en,
    titleDe: raw.title.de,
    statutoryAnchor: loc.statutoryAnchor,
    statutoryAnchorEn: raw.statutoryAnchor.en,
    statutoryAnchorDe: raw.statutoryAnchor.de,
    evidence: redactSensitiveSnippets(evidence),
    remediation: loc.remediation,
    remediationEn: raw.remediation.en,
    remediationDe: raw.remediation.de,
  };
}

function computePageScore(findings) {
  let score = 100;
  for (const f of findings) {
    if (f.severity === 'critical') score -= 24;
    else if (f.severity === 'high') score -= 14;
    else if (f.severity === 'medium') score -= 8;
    else score -= 4;
  }
  return Math.max(0, score);
}

export function analyzeWithdrawPage(rawPage, pageNumber = 1, options = {}) {
  const lang = normalizeLang(options.lang || rawPage?.reportLang || 'en');
  const page = rawPage && typeof rawPage === 'object' ? rawPage : {};
  const pageId = String(page.pageId || page.id || `page-${pageNumber}`);
  const pageUrl = redactUrlSensitiveQuery(page.url || '');
  const pageTitle = redactSensitiveSnippets(page.title || `Page #${pageNumber}`);
  const pageRole = classifyWithdrawPageRole(page);
  const fetchStatus = typeof page.fetchStatus === 'number' ? page.fetchStatus : null;
  const fetchFailed = Boolean(page.fetchFailed) || (fetchStatus !== null && (fetchStatus >= 400 || fetchStatus === 0));

  const visibleBodyText = String(page.visibleBodyText ?? page.bodyText ?? '');
  const headerFooterText = String(page.headerFooterText ?? page.footerText ?? '');
  const combinedText = `${visibleBodyText}\n${headerFooterText}`;
  const controls = Array.isArray(page.interactiveControls) ? page.interactiveControls : [];
  const forms = Array.isArray(page.forms) ? page.forms : [];
  const hiddenDisclosures = Array.isArray(page.hiddenDisclosures) ? page.hiddenDisclosures : [];
  const darkPatternSignals = Array.isArray(page.darkPatternSignals) ? page.darkPatternSignals : [];
  const detectedPlatforms = detectPagePlatforms(page);

  const findings = [];
  const seenRuleIds = new Set();
  const pushFinding = (ruleId, evidence) => {
    if (seenRuleIds.has(ruleId)) return;
    seenRuleIds.add(ruleId);
    findings.push(makeFinding(ruleId, { ...page, pageId, url: pageUrl, title: pageTitle }, pageNumber, evidence, lang));
  };

  if (fetchFailed) {
    pushFinding(
      'MISSING_WITHDRAWAL_BUTTON',
      `Page fetch failed (status ${fetchStatus ?? 'network_error'}) for ${pageUrl || pageId}; withdrawal & cancellation DOM entry controls could not be verified.`
    );
    const pageScore = 85;
    return {
      pageSummary: {
        pageNumber,
        pageId,
        url: pageUrl,
        title: pageTitle,
        pageRole,
        pageLang: String(page.pageLang || 'en'),
        fetchStatus,
        fetchFailed: true,
        hasVisibleWithdrawalEntry: false,
        hasVisibleCancellationEntry: false,
        hasWithdrawalConfirm: false,
        hasCancellationConfirm: false,
        hasSubscriptionCues: false,
        hasLoginWall: false,
        hasHiddenOrLowContrastControl: false,
        darkPatternCount: 0,
        detectedPlatforms: detectedPlatforms.map((d) => d.name),
        criticalCount: 1,
        highCount: 0,
        mediumCount: 0,
        lowCount: 0,
        pageScore,
        status: 'fetch_failed',
      },
      findings,
      signals: detectedPlatforms,
    };
  }

  // Classify controls with strict P1-1 visibility filtering & #1969 P1-3 placeholder-anchor guard
  const visibleControls = controls.filter(isControlEffectivelyVisible);
  const hiddenRelatedControls = controls.filter(
    (c) => !isControlEffectivelyVisible(c) && isControlWithdrawalOrCancelRelated(c)
  );
  const placeholderRelatedControls = visibleControls.filter(
    (c) => isPlaceholderAnchorControl(c) && isControlWithdrawalOrCancelRelated(c)
  );
  const visibleWithdrawalControls = visibleControls.filter(
    (c) =>
      !isPlaceholderAnchorControl(c) &&
      UNAMBIGUOUS_WITHDRAWAL_RE.test(String(c.text || '')) &&
      !MIXED_FLOW_LABEL_RE.test(String(c.text || ''))
  );
  const visibleCancellationControls = visibleControls.filter(
    (c) =>
      !isPlaceholderAnchorControl(c) &&
      UNAMBIGUOUS_CANCELLATION_RE.test(String(c.text || '')) &&
      !MIXED_FLOW_LABEL_RE.test(String(c.text || ''))
  );
  const mixedControls = controls.filter((c) => MIXED_FLOW_LABEL_RE.test(String(c.text || '')));

  const hasHiddenWithdrawalText = hiddenDisclosures.some((h) =>
    /(?:widerruf|withdraw)/i.test(String(h.snippet || ''))
  );
  const hasHiddenCancelText = hiddenDisclosures.some((h) =>
    /(?:k(?:u|\u00fc|ue)ndig|cancel)/i.test(String(h.snippet || ''))
  );

  // Bidirectional headerFooterText fallback ONLY when interactiveControls is not populated
  const textFallbackWithdrawal =
    controls.length === 0 && !hasHiddenWithdrawalText && UNAMBIGUOUS_WITHDRAWAL_RE.test(headerFooterText);
  const textFallbackCancellation =
    controls.length === 0 && !hasHiddenCancelText && UNAMBIGUOUS_CANCELLATION_RE.test(headerFooterText);

  const hasVisibleWithdrawalEntry = visibleWithdrawalControls.length > 0 || textFallbackWithdrawal;
  const hasVisibleCancellationEntry = visibleCancellationControls.length > 0 || textFallbackCancellation;

  const hasSubscriptionCues =
    pageRole === 'cancellation_form' ||
    SUBSCRIPTION_CUE_RE.test(`${visibleBodyText}\n${headerFooterText}\n${pageTitle}\n${pageUrl}`);

  // WD-01: Missing visible statutory withdrawal entry on storefront / account_or_checkout
  if ((pageRole === 'storefront' || pageRole === 'account_or_checkout') && !hasVisibleWithdrawalEntry) {
    const hiddenHint = hiddenRelatedControls.some((c) => UNAMBIGUOUS_WITHDRAWAL_RE.test(String(c.text || '')))
      ? ' Only hidden/collapsed withdrawal control(s) found (cannot satisfy statutory visibility).'
      : '';
    const placeholderWd = placeholderRelatedControls.filter((c) => UNAMBIGUOUS_WITHDRAWAL_RE.test(String(c.text || '')));
    const placeholderHint =
      placeholderWd.length > 0
        ? ` Placeholder/dead anchor link(s) detected (${placeholderWd.map((c) => `"${c.text}" -> "${c.rawHref ?? c.href ?? ''}"`).join(', ')}) and cannot satisfy statutory reachability.`
        : '';
    pushFinding(
      'MISSING_WITHDRAWAL_BUTTON',
      `No visible reachable unambiguous withdrawal entry ("Vertrag widerrufen" / "Withdraw from contract here") found across header, footer, or main content.${hiddenHint}${placeholderHint}`
    );
  }

  // WD-02: Vague / imprecise withdrawal label (zero FP when visible statutory withdrawal button exists)
  const vagueWithdrawalControls = visibleControls.filter((c) => {
    const t = String(c.text || '').trim();
    const h = String(c.href || '');
    if (!VAGUE_WITHDRAWAL_LABEL_RE.test(t)) return false;
    if (/(?:widerruf|withdraw)/i.test(h)) return true;
    return !hasVisibleWithdrawalEntry && WITHDRAWAL_OR_RETURN_HREF_RE.test(h);
  });
  if (vagueWithdrawalControls.length > 0) {
    const samples = vagueWithdrawalControls.map((c) => `"${c.text}" (${c.zone || 'page'})`).join(', ');
    pushFinding(
      'IMPRECISE_WITHDRAWAL_LABEL',
      `Vague control label(s) used for withdrawal/return route instead of unambiguous statutory wording: ${samples}.`
    );
  }

  // WD-03: Login wall blocking direct guest withdrawal/cancellation
  const loginWallControls = controls.filter(
    (c) =>
      isControlWithdrawalOrCancelRelated(c) &&
      (Boolean(c.requiresLoginHint) || LOGIN_HREF_RE.test(String(c.href || '')))
  );
  const loginSignals = darkPatternSignals.filter((s) => s.kind === 'login_wall');
  const loginTextHit =
    pageRole === 'withdrawal_form' || pageRole === 'cancellation_form'
      ? findUnexemptedMatch(combinedText, LOGIN_TEXT_BARRIER_RE, LOGIN_EXEMPTION_RE)
      : null;
  const hasLoginWall = loginWallControls.length > 0 || loginSignals.length > 0 || Boolean(loginTextHit);
  if (hasLoginWall) {
    const parts = [];
    if (loginWallControls.length > 0) {
      parts.push(`control(s) route to login: ${loginWallControls.map((c) => `"${c.text}" -> ${redactUrlSensitiveQuery(c.href)}`).join('; ')}`);
    }
    if (loginSignals.length > 0) parts.push(`signal: ${loginSignals[0].snippet || 'login_wall'}`);
    if (loginTextHit) parts.push(`form barrier text: "${loginTextHit.clause.slice(0, 120)}"`);
    pushFinding('WITHDRAWAL_LOGIN_WALL', `Guest withdrawal/cancellation blocked by login requirement: ${parts.join(' | ')}.`);
  }

  // WD-04: Withdrawal Step-2 confirmation button or identification fields missing
  const withdrawalForms = forms.filter(
    (f) => pageRole === 'withdrawal_form' || /(?:widerruf|withdraw)/i.test(String(f.action || ''))
  );
  let hasWithdrawalConfirm = false;
  if (pageRole === 'withdrawal_form' || withdrawalForms.length > 0) {
    const visibleWdForms = withdrawalForms.filter((f) => f.visible !== false);
    const hasSubmitLabel =
      visibleWdForms.some(
        (f) => Array.isArray(f.submitLabels) && f.submitLabels.some((lbl) => WITHDRAWAL_CONFIRM_SUBMIT_RE.test(String(lbl || '')))
      ) || visibleControls.some((c) => WITHDRAWAL_CONFIRM_SUBMIT_RE.test(String(c.text || '')));
    const hasIdentFields = visibleWdForms.some(
      (f) => Boolean(f.hasNameField) && (Boolean(f.hasContractIdField) || Boolean(f.hasEmailField))
    );
    hasWithdrawalConfirm = hasSubmitLabel && hasIdentFields;
    if (!hasWithdrawalConfirm) {
      const missingParts = [];
      if (visibleWdForms.length === 0) missingParts.push('visible withdrawal confirmation form');
      if (!hasSubmitLabel) missingParts.push('"Widerruf best\u00e4tigen" / "Confirm withdrawal" submit control');
      if (!hasIdentFields) missingParts.push('consumer identification inputs (name + contract/order ID or email)');
      pushFinding('WITHDRAWAL_STEP2_CONFIRM_MISSING', `Withdrawal Step-2 flow missing: ${missingParts.join('; ')}.`);
    }
  }

  // WD-05: Mandatory withdrawal reason required
  const reasonForms = forms.filter((f) => Boolean(f.hasReasonRequiredField));
  const reasonSignals = darkPatternSignals.filter((s) => s.kind === 'mandatory_reason');
  const reasonTextHit =
    pageRole === 'withdrawal_form'
      ? findUnexemptedMatch(combinedText, MANDATORY_REASON_TEXT_RE, MANDATORY_REASON_EXEMPTION_RE)
      : null;
  if (reasonForms.length > 0 || reasonSignals.length > 0 || reasonTextHit) {
    const detail = reasonForms.length > 0
      ? 'withdrawal form marks a reason input/select as required'
      : reasonSignals.length > 0
        ? reasonSignals[0].snippet || 'mandatory_reason signal detected'
        : `text requires withdrawal reason: "${reasonTextHit.clause.slice(0, 120)}"`;
    pushFinding('MANDATORY_WITHDRAWAL_REASON', `Mandatory withdrawal reason barrier detected: ${detail}.`);
  }

  // WD-06: Missing visible Section 312k cancellation button when subscription cues present
  if ((pageRole === 'storefront' || pageRole === 'account_or_checkout') && hasSubscriptionCues && !hasVisibleCancellationEntry) {
    const placeholderCancel = placeholderRelatedControls.filter((c) => UNAMBIGUOUS_CANCELLATION_RE.test(String(c.text || '')));
    const placeholderHint =
      placeholderCancel.length > 0
        ? ` Placeholder/dead anchor link(s) detected (${placeholderCancel.map((c) => `"${c.text}" -> "${c.rawHref ?? c.href ?? ''}"`).join(', ')}) and cannot satisfy statutory reachability.`
        : '';
    pushFinding(
      'MISSING_CANCELLATION_BUTTON',
      `Subscription / recurring billing cues detected without a visible reachable "Vertr\u00e4ge hier k\u00fcndigen" / "Cancel contract here" entry control (\u00a7 312k BGB).${placeholderHint}`
    );
  }

  // WD-07: Cancellation Step-2 confirmation label ("jetzt kuendigen") or statutory fields defect
  const cancelForms = forms.filter(
    (f) => pageRole === 'cancellation_form' || /(?:k(?:u|\u00fc|ue)ndig|cancel)/i.test(String(f.action || ''))
  );
  let hasCancellationConfirm = false;
  if (pageRole === 'cancellation_form' || cancelForms.length > 0) {
    const visibleCancelForms = cancelForms.filter((f) => f.visible !== false);
    const hasConfirmBtn =
      visibleCancelForms.some(
        (f) => Array.isArray(f.submitLabels) && f.submitLabels.some((lbl) => CANCELLATION_CONFIRM_SUBMIT_RE.test(String(lbl || '')))
      ) || visibleControls.some((c) => CANCELLATION_CONFIRM_SUBMIT_RE.test(String(c.text || '')));
    const hasIdent = visibleCancelForms.some(
      (f) => Boolean(f.hasNameField) || Boolean(f.hasContractIdField) || Boolean(f.hasEmailField)
    );
    const hasTypeField = visibleCancelForms.some((f) => Boolean(f.hasCancellationTypeField));
    const hasDateField = visibleCancelForms.some((f) => Boolean(f.hasEffectiveDateField));
    hasCancellationConfirm = hasConfirmBtn && hasIdent && hasTypeField && hasDateField;
    if (!hasCancellationConfirm) {
      const missingParts = [];
      if (visibleCancelForms.length === 0) missingParts.push('visible cancellation confirmation form');
      if (!hasConfirmBtn) missingParts.push('final "jetzt k\u00fcndigen" / "Cancel now" button');
      if (!hasIdent) missingParts.push('consumer identification field');
      if (!hasTypeField) missingParts.push('ordinary/extraordinary cancellation type field');
      if (!hasDateField) missingParts.push('effective cancellation date field');
      pushFinding('CANCELLATION_CONFIRM_LABEL_DEFECT', `Cancellation Step-2 (\u00a7 312k BGB) missing: ${missingParts.join('; ')}.`);
    }
  }

  // WD-08: Mixed withdrawal & cancellation flow under one ambiguous control
  const sameGenericTarget =
    visibleWithdrawalControls.length > 0 &&
    visibleCancellationControls.length > 0 &&
    visibleWithdrawalControls.every((wc) =>
      visibleCancellationControls.some((cc) => wc.href && cc.href && wc.href === cc.href)
    );
  if (mixedControls.length > 0 || sameGenericTarget) {
    const evidence =
      mixedControls.length > 0
        ? `Single control conflates withdrawal and cancellation: ${mixedControls.map((c) => `"${c.text}" (${c.zone || 'page'})`).join(', ')}.`
        : `Withdrawal and cancellation controls route to identical undifferentiated target (${redactUrlSensitiveQuery(visibleWithdrawalControls[0].href)}).`;
    pushFinding('MIXED_WITHDRAWAL_CANCELLATION_FLOW', evidence);
  }

  // WD-09: Hidden, collapsed, tiny (<11px), or low-contrast withdrawal/cancellation control
  const prominenceFailures = [];
  for (const ctrl of controls) {
    if (!isControlWithdrawalOrCancelRelated(ctrl)) continue;
    const prom = evaluateControlProminence(ctrl);
    if (!prom.ok) {
      prominenceFailures.push(`"${ctrl.text || ctrl.tag}" [${ctrl.zone || 'page'}]: ${prom.issues.join(', ')}`);
    }
  }
  for (const hd of hiddenDisclosures) {
    prominenceFailures.push(`${hd.kind || 'hidden'} [${hd.zone || 'page'}]: ${String(hd.snippet || '').slice(0, 80)}`);
  }
  const hasHiddenOrLowContrastControl = prominenceFailures.length > 0;
  if (hasHiddenOrLowContrastControl) {
    pushFinding(
      'HIDDEN_OR_LOW_CONTRAST_BUTTON',
      `Prominence / visibility defect(s) detected: ${prominenceFailures.slice(0, 4).join(' | ')}.`
    );
  }

  // WD-10: Retention dark pattern, confirmshaming, or phone-only barrier (#1969 P1-2 clause-level negation filter)
  const effectiveDarkPatternSignals = darkPatternSignals.filter((s) => !isDarkPatternSignalExempted(s));
  const retentionSignals = effectiveDarkPatternSignals.filter((s) =>
    ['retention_offer', 'confirmshaming', 'phone_only'].includes(String(s.kind || ''))
  );
  const retentionTextHit =
    findUnexemptedMatch(combinedText, OFFER_BARRIER_TEXT_RE, OFFER_EXEMPTION_RE) ||
    findUnexemptedMatch(combinedText, PHONE_BARRIER_TEXT_RE, PHONE_EXEMPTION_RE);
  if (retentionSignals.length > 0 || retentionTextHit) {
    const parts = [];
    if (retentionSignals.length > 0) {
      parts.push(retentionSignals.map((s) => `${s.kind} (${s.zone || 'page'}): ${s.snippet || 'detected'}`).join(' | '));
    }
    if (retentionTextHit) parts.push(`copy: "${retentionTextHit.clause.slice(0, 120)}"`);
    pushFinding('RETENTION_DARK_PATTERN_BARRIER', `Retention or confirmshaming barrier detected: ${parts.join(' | ')}.`);
  }

  // WD-11: Phone (tel:) or mailto: fallback instead of direct online confirmation flow
  const mailtoTelControls = controls.filter(
    (c) =>
      isControlWithdrawalOrCancelRelated(c) &&
      (Boolean(c.isExternalMailtoOrTel) || MAILTO_OR_TEL_RE.test(String(c.href || '')))
  );
  const phoneOnlySignals = effectiveDarkPatternSignals.filter((s) => s.kind === 'phone_only');
  if (mailtoTelControls.length > 0 || phoneOnlySignals.length > 0) {
    const detail =
      mailtoTelControls.length > 0
        ? mailtoTelControls.map((c) => `"${c.text}" (${redactUrlSensitiveQuery(c.href)})`).join(', ')
        : phoneOnlySignals[0].snippet || 'phone-only fallback';
    pushFinding('PHONE_OR_MAILTO_ONLY_FALLBACK', `External tel:/mailto: fallback detected instead of on-site online flow: ${detail}.`);
  }

  // WD-12: Missing frontend durable-medium / email receipt notice on confirmation forms (advisory LOW)
  if ((pageRole === 'withdrawal_form' || pageRole === 'cancellation_form') && !RECEIPT_NOTICE_RE.test(combinedText)) {
    pushFinding(
      'MISSING_STATUTORY_RECEIPT_NOTICE_HINT',
      'Confirmation form page has no frontend notice mentioning immediate durable-medium / email receipt (advisory DOM check; backend receipt delivery is out of scope).'
    );
  }

  const criticalCount = findings.filter((f) => f.severity === 'critical').length;
  const highCount = findings.filter((f) => f.severity === 'high').length;
  const mediumCount = findings.filter((f) => f.severity === 'medium').length;
  const lowCount = findings.filter((f) => f.severity === 'low').length;
  const pageScore = computePageScore(findings);
  const status = criticalCount === 0 && highCount === 0 && mediumCount === 0 && lowCount === 0 ? 'pass' : 'fail';

  return {
    pageSummary: {
      pageNumber,
      pageId,
      url: pageUrl,
      title: pageTitle,
      pageRole,
      pageLang: String(page.pageLang || 'en'),
      fetchStatus,
      fetchFailed: false,
      hasVisibleWithdrawalEntry,
      hasVisibleCancellationEntry,
      hasWithdrawalConfirm,
      hasCancellationConfirm,
      hasSubscriptionCues,
      hasLoginWall,
      hasHiddenOrLowContrastControl,
      darkPatternCount: effectiveDarkPatternSignals.length,
      detectedPlatforms: detectedPlatforms.map((d) => d.name),
      criticalCount,
      highCount,
      mediumCount,
      lowCount,
      pageScore,
      status,
    },
    findings,
    signals: detectedPlatforms,
  };
}

export function analyzeWithdrawBatch(batchInput, options = {}) {
  const src = batchInput && typeof batchInput === 'object' ? batchInput : {};
  const lang = normalizeLang(options.lang || src.reportLang || 'en');
  const rawPages = Array.isArray(src.pages) ? src.pages : src.url ? [src] : [];

  const pageSummaries = [];
  const allFindings = [];
  const signalMap = new Map();

  rawPages.forEach((pg, idx) => {
    const res = analyzeWithdrawPage(pg, idx + 1, { lang });
    pageSummaries.push(res.pageSummary);
    allFindings.push(...res.findings);
    for (const sig of res.signals) {
      const existing = signalMap.get(sig.id);
      if (existing) existing.count += 1;
      else signalMap.set(sig.id, { ...sig, count: 1 });
    }
  });

  const sevRank = { critical: 0, high: 1, medium: 2, low: 3 };
  allFindings.sort((a, b) => (sevRank[a.severity] ?? 9) - (sevRank[b.severity] ?? 9) || a.pageNumber - b.pageNumber);

  const totalPages = pageSummaries.length;
  const passingPages = pageSummaries.filter((p) => p.status === 'pass').length;
  const failedFetches = pageSummaries.filter((p) => p.fetchFailed).length;
  const avgScore =
    totalPages > 0 ? Math.round(pageSummaries.reduce((acc, p) => acc + p.pageScore, 0) / totalPages) : 0;
  const grade = avgScore >= 90 ? 'A' : avgScore >= 75 ? 'B' : avgScore >= 60 ? 'C' : avgScore >= 40 ? 'D' : 'F';

  const summary = {
    totalPages,
    auditedPages: totalPages - failedFetches,
    passingPages,
    failedFetches,
    totalFindings: allFindings.length,
    critical: allFindings.filter((f) => f.severity === 'critical').length,
    high: allFindings.filter((f) => f.severity === 'high').length,
    medium: allFindings.filter((f) => f.severity === 'medium').length,
    low: allFindings.filter((f) => f.severity === 'low').length,
    missingWithdrawalPages: allFindings.filter((f) => f.code === 'WD-01').length,
    missingCancellationPages: allFindings.filter((f) => f.code === 'WD-06').length,
    loginWallPages: allFindings.filter((f) => f.code === 'WD-03').length,
    hiddenControlPages: allFindings.filter((f) => f.code === 'WD-09').length,
    darkPatternPages: allFindings.filter((f) => f.code === 'WD-10').length,
  };

  return {
    batchName: redactSensitiveSnippets(src.batchName || pageSummaries[0]?.title || 'EU Withdrawal & Cancellation Audit'),
    auditedAt: src.auditedAt || new Date().toISOString(),
    reportLang: lang,
    regulatoryProfiles: REGULATORY_REFERENCE_PROFILES,
    score: avgScore,
    grade,
    summary,
    pages: pageSummaries,
    findings: allFindings,
    signals: Array.from(signalMap.values()),
  };
}
