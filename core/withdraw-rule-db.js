/**
 * WithdrawDossier Local v1.0.1 -- Verified Statutory Rule Catalog (WD-01..WD-12)
 * & Offline EU E-Commerce / Subscription Platform Signature DB.
 * Pure ES Module (zero DOM dependencies, zero network calls, 100% ASCII source using \uXXXX escapes).
 *
 * Verified Statutory Scope:
 * - Directive (EU) 2023/2673 amending Directive 2011/83/EU (Art. 11a, mandatory 19 June 2026)
 * - Germany Section 356a BGB (Widerrufsfunktion / Widerrufsbutton)
 * - Germany Section 312k BGB (Kuendigungsbutton for paid continuing consumer contracts)
 */

export const PRODUCT_NAME = 'WithdrawDossier Local';
export const PRODUCT_VERSION = '1.0.1';
export const DICTIONARY_UPDATED_AT = '2026-12-27';

export const STATUTORY_NOTICE = Object.freeze({
  euDirective:
    'Directive (EU) 2023/2673 amending Directive 2011/83/EU (Article 11a, mandatory 19 June 2026): two-step electronic withdrawal function.',
  bgb356a:
    'Germany \u00a7 356a BGB (Widerrufsfunktion / Widerrufsbutton): continuously visible, prominent entry ("Vertrag widerrufen") + confirmation ("Widerruf best\u00e4tigen").',
  bgb312k:
    'Germany \u00a7 312k BGB (K\u00fcndigungsbutton): direct guest-accessible cancellation entry ("Vertr\u00e4ge hier k\u00fcndigen") + final confirmation ("jetzt k\u00fcndigen").',
});

export const SCOPE_DISCLAIMER = Object.freeze({
  en:
    'FRONTEND DOM & ENTRY-POINT REACHABILITY PRE-CHECK ONLY -- NOT LEGAL ADVICE (RDG): This offline dossier inspects visible frontend DOM controls, labels, forms, contrast, and link targets only. It does NOT verify backend durable-medium email receipts (Art. 11a(4) Directive 2011/83/EU, \u00a7 356a Abs. 4 BGB, \u00a7 312k Abs. 4 BGB) and does NOT constitute legal advice under the German Rechtsdienstleistungsgesetz (RDG).',
  de:
    'NUR FRONTEND-DOM- & ERREICHBARKEITS-VORPR\u00dcFUNG -- KEINE RECHTSBERATUNG (RDG): Dieses Offline-Dossier pr\u00fcft ausschlie\u00dflich sichtbare Frontend-DOM-Schaltfl\u00e4chen, Beschriftungen, Formulare, Kontraste und Linkziele. Es pr\u00fcft KEINE serverseitigen Eingangsbest\u00e4tigungen auf dauerhaftem Datentr\u00e4ger (Art. 11a Abs. 4 RL 2011/83/EU, \u00a7 356a Abs. 4 BGB, \u00a7 312k Abs. 4 BGB) und stellt keine Rechtsdienstleistung i.S.d. Rechtsdienstleistungsgesetzes (RDG) dar.',
});

export const REGULATORY_REFERENCE_PROFILES = Object.freeze({
  EU_2023_2673_ART_11A: Object.freeze({
    id: 'EU_2023_2673_ART_11A',
    effectiveDate: '2026-06-19',
    anchorRef: 'Directive (EU) 2023/2673 / Art. 11a Dir. 2011/83/EU',
    labelEn: 'EU Directive (EU) 2023/2673 (Art. 11a Withdrawal Function)',
    labelDe: 'EU-Richtlinie (EU) 2023/2673 (Art. 11a Widerrufsfunktion)',
    noteEn:
      'Requires prominent, continuously available withdrawal control ("withdraw from contract here" or equivalent) + identification-only form + "confirm withdrawal" button.',
    noteDe:
      'Verlangt eine gut lesbare, st\u00e4ndig verf\u00fcgbare Widerrufsschaltfl\u00e4che + Identifikationsformular + Best\u00e4tigungsschaltfl\u00e4che ("Widerruf best\u00e4tigen").',
  }),
  DE_BGB_356A: Object.freeze({
    id: 'DE_BGB_356A',
    effectiveDate: '2026-06-19',
    anchorRef: '\u00a7 356a BGB',
    labelEn: 'Germany \u00a7 356a BGB (Widerrufsbutton)',
    labelDe: 'Deutschland \u00a7 356a BGB (Widerrufsfunktion / Widerrufsbutton)',
    noteEn:
      'Step 1 "Vertrag widerrufen" continuously visible without login wall; Step 2 identification fields without mandatory reason; Step 3 "Widerruf best\u00e4tigen".',
    noteDe:
      'Stufe 1 "Vertrag widerrufen" st\u00e4ndig sichtbar ohne Login-Zwang; Stufe 2 Identifikationsfelder ohne Pflichtgrund; Stufe 3 "Widerruf best\u00e4tigen".',
  }),
  DE_BGB_312K: Object.freeze({
    id: 'DE_BGB_312K',
    effectiveDate: '2022-07-01',
    anchorRef: '\u00a7 312k BGB',
    labelEn: 'Germany \u00a7 312k BGB (K\u00fcndigungsbutton)',
    labelDe: 'Deutschland \u00a7 312k BGB (K\u00fcndigungsbutton f\u00fcr Dauerschuldverh\u00e4ltnisse)',
    noteEn:
      'Direct link "Vertr\u00e4ge hier k\u00fcndigen" without login wall -> confirmation page with cancellation type, date, identification, and "jetzt k\u00fcndigen".',
    noteDe:
      'Direktlink "Vertr\u00e4ge hier k\u00fcndigen" ohne Login-Zwang -> Best\u00e4tigungsseite mit K\u00fcndigungsart, Datum, Identifikation und Schaltfl\u00e4che "jetzt k\u00fcndigen".',
  }),
});

export const RULE_CATALOG = Object.freeze([
  Object.freeze({
    code: 'WD-01',
    ruleId: 'MISSING_WITHDRAWAL_BUTTON',
    severity: 'critical',
    category: 'withdrawal_entry',
    statutoryAnchor: Object.freeze({
      en: 'Directive (EU) 2023/2673 Art. 11a(1)-(2) (mandatory 19 June 2026) / \u00a7 356a BGB',
      de: 'RL (EU) 2023/2673 Art. 11a Abs. 1-2 (ab 19. Juni 2026) / \u00a7 356a BGB',
    }),
    title: Object.freeze({
      en: 'Missing Visible Statutory Withdrawal Entry Control',
      de: 'Fehlende sichtbare Widerrufs-Schaltfl\u00e4che ("Vertrag widerrufen")',
    }),
    remediation: Object.freeze({
      en: 'Place a continuously visible, prominent entry control labeled "Vertrag widerrufen" (DE) or "Withdraw from contract here" (EN) in the persistent footer or main navigation without login barriers.',
      de: 'Platzieren Sie eine st\u00e4ndig sichtbare, gut lesbare Schaltfl\u00e4che mit der eindeutigen Beschriftung "Vertrag widerrufen" im persistenten Footer oder der Hauptnavigation ohne Login-Zwang.',
    }),
  }),
  Object.freeze({
    code: 'WD-02',
    ruleId: 'IMPRECISE_WITHDRAWAL_LABEL',
    severity: 'high',
    category: 'withdrawal_entry',
    statutoryAnchor: Object.freeze({
      en: 'Directive (EU) 2023/2673 Art. 11a(2) / \u00a7 356a BGB',
      de: 'RL (EU) 2023/2673 Art. 11a Abs. 2 / \u00a7 356a BGB',
    }),
    title: Object.freeze({
      en: 'Imprecise or Vague Withdrawal Control Label',
      de: 'Unklare oder mehrdeutige Beschriftung des Widerrufs-Einstiegs',
    }),
    remediation: Object.freeze({
      en: 'Replace vague labels ("Hilfe", "Kontakt", "Retoure", "Support", "Returns") with unambiguous statutory wording such as "Vertrag widerrufen" or "Withdraw from contract here".',
      de: 'Ersetzen Sie ungenaue Bezeichnungen ("Hilfe", "Kontakt", "Retoure", "Support") durch die eindeutige gesetzliche Formulierung "Vertrag widerrufen".',
    }),
  }),
  Object.freeze({
    code: 'WD-03',
    ruleId: 'WITHDRAWAL_LOGIN_WALL',
    severity: 'critical',
    category: 'withdrawal_entry',
    statutoryAnchor: Object.freeze({
      en: 'Directive (EU) 2023/2673 Art. 11a(2) / \u00a7 356a BGB / \u00a7 312k Abs. 2 BGB',
      de: 'RL (EU) 2023/2673 Art. 11a Abs. 2 / \u00a7 356a BGB / \u00a7 312k Abs. 2 BGB',
    }),
    title: Object.freeze({
      en: 'Login Wall Blocking Direct Guest Withdrawal or Cancellation',
      de: 'Login-Schranke blockiert direkten Widerrufs- oder K\u00fcndigungszugang',
    }),
    remediation: Object.freeze({
      en: 'Route the entry button directly to a guest-accessible confirmation page without redirecting through /login, /signin, or /anmelden; allow contract identification via order number and name/email.',
      de: 'Verlinken Sie die Schaltfl\u00e4che direkt auf die Best\u00e4tigungsseite ohne Umleitung \u00fcber /login oder /anmelden; erm\u00f6glichen Sie die Identifikation per Bestell-/Vertragsnummer und Name/E-Mail.',
    }),
  }),
  Object.freeze({
    code: 'WD-04',
    ruleId: 'WITHDRAWAL_STEP2_CONFIRM_MISSING',
    severity: 'critical',
    category: 'withdrawal_flow',
    statutoryAnchor: Object.freeze({
      en: 'Directive (EU) 2023/2673 Art. 11a(3) / \u00a7 356a BGB',
      de: 'RL (EU) 2023/2673 Art. 11a Abs. 3 / \u00a7 356a BGB',
    }),
    title: Object.freeze({
      en: 'Withdrawal Step-2 Confirmation Button or Identification Fields Missing',
      de: 'Fehlende Best\u00e4tigungsschaltfl\u00e4che ("Widerruf best\u00e4tigen") oder Identifikationsfelder',
    }),
    remediation: Object.freeze({
      en: 'Provide an explicit visible confirmation button labeled "Widerruf best\u00e4tigen" / "Confirm withdrawal" along with clear consumer identification inputs (name + order/contract ID or email).',
      de: 'Stellen Sie eine sichtbare Best\u00e4tigungsschaltfl\u00e4che "Widerruf best\u00e4tigen" sowie eindeutige Identifikationsfelder (Name sowie Bestell-/Vertragsnummer oder E-Mail) bereit.',
    }),
  }),
  Object.freeze({
    code: 'WD-05',
    ruleId: 'MANDATORY_WITHDRAWAL_REASON',
    severity: 'high',
    category: 'withdrawal_flow',
    statutoryAnchor: Object.freeze({
      en: 'Directive 2011/83/EU Art. 9(1) & Art. 11a / \u00a7 355 Abs. 1 & \u00a7 356a BGB',
      de: 'RL 2011/83/EU Art. 9 Abs. 1 & Art. 11a / \u00a7 355 Abs. 1 & \u00a7 356a BGB',
    }),
    title: Object.freeze({
      en: 'Mandatory Withdrawal Reason Required in Form',
      de: 'Verpflichtende Angabe eines Widerrufsgrundes im Formular',
    }),
    remediation: Object.freeze({
      en: 'Remove the required attribute from any withdrawal reason select/textarea; statutory consumer withdrawal must be exercisable without giving any reason.',
      de: 'Entfernen Sie die Pflichtfeld-Anforderung (required) bei Widerrufsgr\u00fcnden; der gesetzliche Widerruf muss ohne Angabe von Gr\u00fcnden m\u00f6glich sein.',
    }),
  }),
  Object.freeze({
    code: 'WD-06',
    ruleId: 'MISSING_CANCELLATION_BUTTON',
    severity: 'critical',
    category: 'cancellation_entry',
    statutoryAnchor: Object.freeze({
      en: 'Germany \u00a7 312k Abs. 2 BGB (K\u00fcndigungsbutton for paid continuing consumer contracts)',
      de: 'Deutschland \u00a7 312k Abs. 2 BGB (K\u00fcndigungsbutton f\u00fcr entgeltliche Dauerschuldverh\u00e4ltnisse)',
    }),
    title: Object.freeze({
      en: 'Missing Visible Cancellation Button on Subscription / Recurring Contract Page',
      de: 'Fehlende sichtbare K\u00fcndigungsschaltfl\u00e4che ("Vertr\u00e4ge hier k\u00fcndigen") bei Abo-/Laufzeitangebot',
    }),
    remediation: Object.freeze({
      en: 'Add a continuously visible, directly accessible control labeled "Vertr\u00e4ge hier k\u00fcndigen" (DE) or "Cancel contract here" (EN) linking straight to the cancellation confirmation page without login.',
      de: 'Erg\u00e4nzen Sie eine st\u00e4ndig sichtbare, unmittelbar zug\u00e4ngliche Schaltfl\u00e4che "Vertr\u00e4ge hier k\u00fcndigen", die direkt ohne Login zur K\u00fcndigungsbest\u00e4tigungsseite f\u00fchrt.',
    }),
  }),
  Object.freeze({
    code: 'WD-07',
    ruleId: 'CANCELLATION_CONFIRM_LABEL_DEFECT',
    severity: 'high',
    category: 'cancellation_flow',
    statutoryAnchor: Object.freeze({
      en: 'Germany \u00a7 312k Abs. 2 S. 3-4 BGB (Confirmation Page & "jetzt k\u00fcndigen")',
      de: 'Deutschland \u00a7 312k Abs. 2 S. 3-4 BGB (Best\u00e4tigungsseite & "jetzt k\u00fcndigen")',
    }),
    title: Object.freeze({
      en: 'Cancellation Confirmation Button Label or Required Statutory Fields Defect',
      de: 'Mangelhafte Best\u00e4tigungsschaltfl\u00e4che ("jetzt k\u00fcndigen") oder fehlende Pflichtangaben',
    }),
    remediation: Object.freeze({
      en: 'Label the final submit button unambiguously "jetzt k\u00fcndigen" (DE) or "Cancel now" (EN) and include ordinary/extraordinary cancellation type, effective date, and consumer identification fields.',
      de: 'Beschriften Sie die finale Best\u00e4tigungsschaltfl\u00e4che eindeutig mit "jetzt k\u00fcndigen" und bieten Sie Felder f\u00fcr K\u00fcndigungsart (ordentlich/au\u00dferordentlich), K\u00fcndigungszeitpunkt und Kundenidentifikation.',
    }),
  }),
  Object.freeze({
    code: 'WD-08',
    ruleId: 'MIXED_WITHDRAWAL_CANCELLATION_FLOW',
    severity: 'medium',
    category: 'withdrawal_entry',
    statutoryAnchor: Object.freeze({
      en: 'Directive (EU) 2023/2673 Art. 11a / \u00a7 356a BGB vs. \u00a7 312k BGB',
      de: 'RL (EU) 2023/2673 Art. 11a / \u00a7 356a BGB vs. \u00a7 312k BGB',
    }),
    title: Object.freeze({
      en: 'Conflated Statutory Withdrawal (\u00a7 356a) and Recurring Cancellation (\u00a7 312k) Entry',
      de: 'Vermischung von gesetzlichem Widerruf (\u00a7 356a BGB) und Vertragsk\u00fcndigung (\u00a7 312k BGB)',
    }),
    remediation: Object.freeze({
      en: 'Provide separate, clearly distinct controls and confirmation pages for 14-day statutory withdrawal ("Vertrag widerrufen") and recurring contract cancellation ("Vertr\u00e4ge hier k\u00fcndigen").',
      de: 'Trennen Sie den 14-t\u00e4gigen gesetzlichen Widerruf ("Vertrag widerrufen") und die laufende Vertragsk\u00fcndigung ("Vertr\u00e4ge hier k\u00fcndigen") in zwei eindeutig getrennte Schaltfl\u00e4chen und Best\u00e4tigungsseiten.',
    }),
  }),
  Object.freeze({
    code: 'WD-09',
    ruleId: 'HIDDEN_OR_LOW_CONTRAST_BUTTON',
    severity: 'high',
    category: 'accessibility_prominence',
    statutoryAnchor: Object.freeze({
      en: 'Directive (EU) 2023/2673 Art. 11a(2) / \u00a7 356a BGB / \u00a7 312k Abs. 2 BGB (Legible & Prominent)',
      de: 'RL (EU) 2023/2673 Art. 11a Abs. 2 / \u00a7 356a BGB / \u00a7 312k Abs. 2 BGB (Gut lesbar & hervorgehoben)',
    }),
    title: Object.freeze({
      en: 'Hidden, Collapsed, Tiny (<11px), or Low-Contrast Withdrawal / Cancellation Control',
      de: 'Versteckte, eingeklappte, zu kleine (<11px) oder kontrastarme Schaltfl\u00e4che',
    }),
    remediation: Object.freeze({
      en: 'Ensure withdrawal and cancellation controls are never hidden via display:none, opacity:0, or closed <details>, maintain >=11px readable font size, and meet WCAG contrast (>=4.5:1 normal / >=3.0:1 large).',
      de: 'Stellen Sie sicher, dass Widerrufs- und K\u00fcndigungsschaltfl\u00e4chen nicht per display:none, opacity:0 oder eingeklapptem <details> verborgen sind, mindestens 11px Schriftgr\u00f6\u00dfe haben und WCAG-Kontrast (\u22654,5:1 bzw. \u22653,0:1) erf\u00fcllen.',
    }),
  }),
  Object.freeze({
    code: 'WD-10',
    ruleId: 'RETENTION_DARK_PATTERN_BARRIER',
    severity: 'high',
    category: 'dark_pattern',
    statutoryAnchor: Object.freeze({
      en: 'Directive (EU) 2023/2673 Art. 11a / \u00a7 356a BGB / \u00a7 312k Abs. 2 BGB',
      de: 'RL (EU) 2023/2673 Art. 11a / \u00a7 356a BGB / \u00a7 312k Abs. 2 BGB',
    }),
    title: Object.freeze({
      en: 'Retention Dark Pattern, Confirmshaming, or Phone/Chat Interception Barrier',
      de: 'Retention-Dark-Pattern, Confirmshaming oder erzwungene Hotline-/Chat-H\u00fcrde',
    }),
    remediation: Object.freeze({
      en: 'Remove intercepting discount pop-ins, confirmshaming copy, and mandatory hotline/chat steps blocking direct online submission of withdrawal or cancellation.',
      de: 'Entfernen Sie abfangende Rabatt-Pop-ins, Confirmshaming-Formulierungen sowie verpflichtende Hotline- oder Chat-Zwischenschritte vor der direkten Online-Best\u00e4tigung.',
    }),
  }),
  Object.freeze({
    code: 'WD-11',
    ruleId: 'PHONE_OR_MAILTO_ONLY_FALLBACK',
    severity: 'medium',
    category: 'withdrawal_flow',
    statutoryAnchor: Object.freeze({
      en: 'Directive (EU) 2023/2673 Art. 11a(1)-(3) / \u00a7 356a BGB / \u00a7 312k Abs. 2 BGB',
      de: 'RL (EU) 2023/2673 Art. 11a Abs. 1-3 / \u00a7 356a BGB / \u00a7 312k Abs. 2 BGB',
    }),
    title: Object.freeze({
      en: 'Phone (tel:) or Email (mailto:) Fallback Instead of Direct Online Confirmation Flow',
      de: 'Nur Telefon- (tel:) oder E-Mail-Link (mailto:) statt direktem Online-Best\u00e4tigungsprozess',
    }),
    remediation: Object.freeze({
      en: 'Replace tel: or mailto: links on statutory withdrawal/cancellation buttons with a dedicated on-site HTTPS confirmation form capable of immediate electronic submission.',
      de: 'Ersetzen Sie tel:- oder mailto:-Links an gesetzlichen Widerrufs-/K\u00fcndigungsschaltfl\u00e4chen durch ein eigenes HTTPS-Online-Best\u00e4tigungsformular auf der Website.',
    }),
  }),
  Object.freeze({
    code: 'WD-12',
    ruleId: 'MISSING_STATUTORY_RECEIPT_NOTICE_HINT',
    severity: 'low',
    category: 'receipt_notice',
    statutoryAnchor: Object.freeze({
      en: 'Directive (EU) 2023/2673 Art. 11a(4) / \u00a7 356a Abs. 4 BGB / \u00a7 312k Abs. 4 BGB (Advisory Frontend Hint Only)',
      de: 'RL (EU) 2023/2673 Art. 11a Abs. 4 / \u00a7 356a Abs. 4 BGB / \u00a7 312k Abs. 4 BGB (Nur Frontend-Hinweis)',
    }),
    title: Object.freeze({
      en: 'No Frontend Notice of Immediate Durable-Medium / Email Receipt (Advisory)',
      de: 'Kein Frontend-Hinweis auf unverz\u00fcgliche Eingangsbest\u00e4tigung per E-Mail (Hinweis)',
    }),
    remediation: Object.freeze({
      en: 'Add a clear user-facing confirmation notice explaining that an immediate durable-medium / email receipt (including date and time) will be issued upon submission. Note: backend email delivery must be verified separately outside DOM scope.',
      de: 'Erg\u00e4nzen Sie einen klaren Hinweis, dass nach Absenden unverz\u00fcglich eine Eingangsbest\u00e4tigung per E-Mail (auf dauerhaftem Datentr\u00e4ger mit Datum/Uhrzeit) erfolgt. Hinweis: Der serverseitige Versand ist separat au\u00dferhalb des DOM zu pr\u00fcfen.',
    }),
  }),
]);


export const RULE_MAP = Object.freeze(
  Object.fromEntries(RULE_CATALOG.map((r) => [r.ruleId, r]))
);

export const PLATFORM_SIGNATURES = Object.freeze([
  Object.freeze({ id: 'shopify', name: 'Shopify', category: 'EU Storefront Platform', pattern: /cdn\.shopify\.com|shopify\.shop|myshopify\.com|shopify-section/i }),
  Object.freeze({ id: 'shopware', name: 'Shopware', category: 'DACH E-Commerce Platform', pattern: /shopware|sw-csrf|storefront\/assets\/shopware/i }),
  Object.freeze({ id: 'woocommerce', name: 'WooCommerce', category: 'EU Storefront Platform', pattern: /woocommerce|wc-blocks|wp-content\/plugins\/woocommerce/i }),
  Object.freeze({ id: 'magento', name: 'Adobe Commerce / Magento', category: 'Enterprise E-Commerce', pattern: /mage\/cookies|magento|static\/version\d+\/frontend/i }),
  Object.freeze({ id: 'oxid', name: 'OXID eSales', category: 'DACH E-Commerce Platform', pattern: /oxid-esales|oxarticles|oxbasket/i }),
  Object.freeze({ id: 'jtl-shop', name: 'JTL-Shop', category: 'DACH E-Commerce Platform', pattern: /jtl-shop|jtlshop|templates\/nova/i }),
  Object.freeze({ id: 'gambio', name: 'Gambio', category: 'DACH E-Commerce Platform', pattern: /gambio|gx-modules|gm_javascript/i }),
  Object.freeze({ id: 'plentyone', name: 'PlentyONE / plentymarkets', category: 'DACH E-Commerce Platform', pattern: /plentymarkets|plentyone|ceres-storefront/i }),
  Object.freeze({ id: 'spryker', name: 'Spryker Commerce', category: 'Enterprise E-Commerce', pattern: /spryker|yves-frontend/i }),
  Object.freeze({ id: 'prestashop', name: 'PrestaShop', category: 'EU Storefront Platform', pattern: /prestashop|ps_shoppingcart/i }),
  Object.freeze({ id: 'bigcommerce', name: 'BigCommerce', category: 'EU Storefront Platform', pattern: /bigcommerce|cdn11\.bigcommerce\.com/i }),
  Object.freeze({ id: 'wix-stores', name: 'Wix Stores', category: 'Storefront Builder', pattern: /wixstatic\.com|wix-ecom/i }),
  Object.freeze({ id: 'squarespace', name: 'Squarespace Commerce', category: 'Storefront Builder', pattern: /squarespace-cdn|sqsp-commerce/i }),
  Object.freeze({ id: 'stripe-billing', name: 'Stripe Billing', category: 'Subscription Billing', pattern: /js\.stripe\.com|billing\.stripe\.com/i }),
  Object.freeze({ id: 'chargebee', name: 'Chargebee', category: 'Subscription Billing', pattern: /js\.chargebee\.com|chargebee\.com/i }),
  Object.freeze({ id: 'recurly', name: 'Recurly', category: 'Subscription Billing', pattern: /js\.recurly\.com|recurly\.com/i }),
  Object.freeze({ id: 'paddle', name: 'Paddle', category: 'Merchant of Record', pattern: /cdn\.paddle\.com|paddle\.js/i }),
  Object.freeze({ id: 'mollie', name: 'Mollie', category: 'EU Payment Provider', pattern: /js\.mollie\.com|mollie\.com/i }),
  Object.freeze({ id: 'klarna', name: 'Klarna', category: 'EU Payment Provider', pattern: /x\.klarnacdn\.net|klarna-payments/i }),
  Object.freeze({ id: 'paypal', name: 'PayPal Subscriptions', category: 'Payment & Subscriptions', pattern: /paypal\.com\/sdk|paypalobjects\.com/i }),
  Object.freeze({ id: 'adyen', name: 'Adyen', category: 'EU Payment Provider', pattern: /checkoutshopper-live\.adyen\.com|adyen\.js/i }),
  Object.freeze({ id: 'billwerk', name: 'Billwerk+', category: 'DACH Subscription Billing', pattern: /billwerk|reepay/i }),
  Object.freeze({ id: 'trusted-shops', name: 'Trusted Shops', category: 'EU Trust & Compliance Seal', pattern: /widgets\.trustedshops\.com|trustedshops/i }),
  Object.freeze({ id: 'haendlerbund', name: 'Haendlerbund', category: 'DACH Legal Compliance', pattern: /haendlerbund|h\u00e4ndlerbund/i }),
]);

export const WITHDRAW_RULE_DB = Object.freeze({
  meta: Object.freeze({
    product: PRODUCT_NAME,
    version: PRODUCT_VERSION,
    dictionaryUpdatedAt: DICTIONARY_UPDATED_AT,
    ruleCount: RULE_CATALOG.length,
    signatureCount: PLATFORM_SIGNATURES.length,
  }),
  rules: RULE_CATALOG,
  signatures: PLATFORM_SIGNATURES,
  regulatoryProfiles: REGULATORY_REFERENCE_PROFILES,
});

export function normalizeLang(lang) {
  return String(lang || 'en').trim().toLowerCase().startsWith('de') ? 'de' : 'en';
}

export function getLocalizedRule(ruleId, lang = 'en') {
  const rule = RULE_MAP[ruleId] || RULE_CATALOG.find((r) => r.code === ruleId);
  if (!rule) return null;
  const l = normalizeLang(lang);
  return {
    code: rule.code,
    ruleId: rule.ruleId,
    severity: rule.severity,
    category: rule.category,
    statutoryAnchor: rule.statutoryAnchor[l] || rule.statutoryAnchor.en,
    title: rule.title[l] || rule.title.en,
    remediation: rule.remediation[l] || rule.remediation.en,
  };
}

export function normalizeHostname(urlStr) {
  try {
    return new URL(String(urlStr || '')).hostname.toLowerCase();
  } catch {
    return '';
  }
}
