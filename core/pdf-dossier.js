/**
 * Pure-local vector A4 Bilingual (EN / DE) White-Label PDF Dossier generator
 * for WithdrawDossier Local v1.0.1 (Directive (EU) 2023/2673 Art. 11a,
 * Germany \u00a7 356a BGB Widerrufsbutton & \u00a7 312k BGB K\u00fcndigungsbutton).
 * Zero DOM dependencies, zero network calls, 100% ASCII source using \uXXXX escapes.
 *
 * Guarantees:
 * - Preserves German WinAnsi Latin-1 characters (\u00e4 \u00f6 \u00fc \u00c4 \u00d6 \u00dc \u00df \u00a7 \u20ac) verbatim.
 * - keepWithNext pre-measurement -> 0 orphan table headers & 0 orphan section headings.
 * - Exact font.widthOfTextAtSize wrapping -> maxRightX1 <= 545.5pt (0.00pt overflow), minFont >= 7.6pt, 0 overlaps.
 * - Shared isStrictSafeContactEmail defense-in-depth on Contact: row + real SHA-256 footer.
 */
import { FREE_FINDING_CAP, FREE_PAGE_CAP } from './license-guard.js';
import {
  PRODUCT_NAME,
  PRODUCT_VERSION,
  REGULATORY_REFERENCE_PROFILES,
  SCOPE_DISCLAIMER,
  getLocalizedRule,
  normalizeLang,
} from './withdraw-rule-db.js';
import {
  DEFAULT_BRAND_CONFIG,
  buildWithdrawDossier,
  computeDossierSha256,
  isStrictSafeContactEmail,
  sliceDossierForTier,
  validateBrandConfig,
} from './withdraw-dossier-model.js';
import {
  PDF_LAYOUT,
  SEVERITY_RGB,
  createLayoutContext,
  decodeBase64ToBytes,
  hexToRgbTuple,
  sanitizeWinAnsi,
  wrapTextByWidth,
} from './pdf-layout-util.js';

export { PDF_LAYOUT, sanitizeWinAnsi, wrapTextByWidth };

const PDF_COPY = Object.freeze({
  en: Object.freeze({
    defaultPreviewTitle: 'WithdrawDossier Local -- EU Art. 11a & \u00a7 356a / \u00a7 312k BGB Preview',
    defaultAgencyFree: 'WithdrawDossier Local (Free Preview)',
    bannerSub: 'Directive (EU) 2023/2673 Art. 11a (19 June 2026) | \u00a7 356a & \u00a7 312k BGB DOM Pre-Check',
    preparedBy: 'Prepared By',
    auditor: 'Auditor',
    client: 'Client',
    contact: 'Contact',
    batch: 'Batch',
    langLabel: 'Report Language',
    ruleDb: 'Rule DB',
    primaryUrl: 'Primary URL',
    reportMode: 'Report Mode',
    generated: 'Generated',
    auditNotes: 'Audit Notes',
    modeWhiteLabel: 'EU E-Commerce Agency White-Label Full Batch',
    modeSolo: 'Solo Full Batch (Clean PDF)',
    modeFree: `Free Preview (First ${FREE_PAGE_CAP} Pages / Top-${FREE_FINDING_CAP} Findings Watermarked)`,
    secExec: 'Executive Summary & Art. 11a / \u00a7 356a / \u00a7 312k BGB Readiness Score',
    kpiScore: 'Readiness Score',
    kpiPages: 'Pages Audited',
    kpiFindings: 'Findings (Crit/High)',
    kpiButtons: 'WD-01 / WD-06 Gaps',
    secMatrix: 'Audited Storefront, Withdrawal & Cancellation Matrix',
    colPage: 'Page & Role',
    colWd: 'Withdrawal (\u00a7 356a)',
    colCancel: 'Cancel (\u00a7 312k) & UI',
    colStatus: 'Status & Counts',
    secSignals: 'Detected Storefront, Subscription & Compliance Stack',
    colPlat: 'Detected Platform / Provider',
    colCat: 'Category',
    colSigId: 'Signature ID',
    colPages: 'Pages',
    secFindings: 'Prioritized Technical Findings & Remediation Register',
    emptyFindings: 'No frontend DOM defects were flagged across the audited pages in this dossier.',
    observed: 'Observed',
    action: 'Action',
    anchor: 'Statutory Ref',
    secAppendix: 'Verified Statutory Reference Scope (Verify with Legal Counsel)',
    colStatRule: 'Statutory Anchor',
    colEff: 'Effective',
    colNote: 'Frontend Pre-Check Scope Note (Not Legal Advice / RDG)',
    footerNotice:
      'Frontend DOM & entry-point reachability pre-check only -- NOT legal advice (German RDG); backend email receipts out of scope.',
    watermark: 'FREE PREVIEW -- WITHDRAWDOSSIER LOCAL',
    pageOf: (cur, tot) => `Page ${cur} of ${tot}`,
    freePageCallout: (inc, tot) =>
      `Free Preview shows first ${inc} of ${tot} audited pages. Unlock Solo ($39) or Agency White-Label ($59) for unlimited batching, clean PDFs, and BOM CSV exports.`,
    freeFindCallout: (inc, tot) =>
      `Free Preview shows top ${inc} of ${tot} findings. Unlock Solo ($39) or Agency White-Label ($59) for the full register and CSV exports.`,
  }),
  de: Object.freeze({
    defaultPreviewTitle: 'WithdrawDossier Local -- EU Art. 11a & \u00a7 356a / \u00a7 312k BGB Vorpr\u00fcfung',
    defaultAgencyFree: 'WithdrawDossier Local (Kostenlose Vorschau)',
    bannerSub: 'RL (EU) 2023/2673 Art. 11a (19. Juni 2026) | \u00a7 356a & \u00a7 312k BGB DOM-Vorpr\u00fcfung',
    preparedBy: 'Erstellt durch',
    auditor: 'Pr\u00fcfer',
    client: 'Auftraggeber',
    contact: 'Kontakt',
    batch: 'Pr\u00fcflauf',
    langLabel: 'Berichtssprache',
    ruleDb: 'Regelwerk',
    primaryUrl: 'Haupt-URL',
    reportMode: 'Berichtsmodus',
    generated: 'Erstellt am',
    auditNotes: 'Pr\u00fcfhinweise',
    modeWhiteLabel: 'EU-E-Commerce Agentur White-Label Vollbericht (\u20ac / EUR)',
    modeSolo: 'Solo Vollbericht (ohne Wasserzeichen)',
    modeFree: `Kostenlose Vorschau (Erste ${FREE_PAGE_CAP} Seiten / Top-${FREE_FINDING_CAP} Befunde mit Wasserzeichen)`,
    secExec: 'Zusammenfassung & Pr\u00fcfergebnis (Art. 11a / \u00a7 356a / \u00a7 312k BGB)',
    kpiScore: 'Pr\u00fcf-Score',
    kpiPages: 'Gepr\u00fcfte Seiten',
    kpiFindings: 'Befunde (Krit./Hoch)',
    kpiButtons: 'WD-01 / WD-06 L\u00fccken',
    secMatrix: 'Gepr\u00fcfte Shop-, Widerrufs- & K\u00fcndigungsseiten (\u00dcbersicht)',
    colPage: 'Seite & Rolle',
    colWd: 'Widerruf (\u00a7 356a)',
    colCancel: 'K\u00fcndigung (\u00a7 312k) & UI',
    colStatus: 'Status & Z\u00e4hler',
    secSignals: 'Erkannte Shop-, Abo- & Zahlungsplattformen',
    colPlat: 'Erkannte Plattform / Anbieter',
    colCat: 'Kategorie',
    colSigId: 'Signatur-ID',
    colPages: 'Seiten',
    secFindings: 'Priorisierte technische Befunde & Ma\u00dfnahmenliste',
    emptyFindings: 'Auf den gepr\u00fcften Seiten dieses Dossiers wurden keine Frontend-DOM-M\u00e4ngel festgestellt.',
    observed: 'Feststellung',
    action: 'Ma\u00dfnahme',
    anchor: 'Rechtsanker',
    secAppendix: 'Verifizierter Rechtsrahmen (\u00dcberpr\u00fcfung durch Rechtsberatung empfohlen)',
    colStatRule: 'Norm / Richtlinie',
    colEff: 'G\u00fcltig ab',
    colNote: 'Hinweis zum Frontend-Pr\u00fcfumfang (Keine Rechtsberatung i.S.d. RDG)',
    footerNotice:
      'Nur Frontend-DOM- & Erreichbarkeits-Vorpr\u00fcfung -- Keine Rechtsberatung (RDG); serverseitige E-Mail-Best\u00e4tigungen nicht gepr\u00fcft.',
    watermark: 'KOSTENLOSE VORSCHAU -- WITHDRAWDOSSIER LOCAL',
    pageOf: (cur, tot) => `Seite ${cur} von ${tot}`,
    freePageCallout: (inc, tot) =>
      `Kostenlose Vorschau zeigt ${inc} von ${tot} gepr\u00fcften Seiten. Solo (39 $) oder Agentur White-Label (59 $) f\u00fcr Vollbericht & CSV-Export.`,
    freeFindCallout: (inc, tot) =>
      `Kostenlose Vorschau zeigt Top ${inc} von ${tot} Befunden. Solo (39 $) oder Agentur White-Label (59 $) schaltet die volle Ma\u00dfnahmenliste frei.`,
  }),
});

export function buildContactMetaRow(contactEmail, lang = 'en') {
  const safeEmail = isStrictSafeContactEmail(contactEmail);
  const label = normalizeLang(lang) === 'de' ? 'Kontakt' : 'Contact';
  return {
    text: `${label}: ${contactEmail || 'n/a'}`,
    redact: !safeEmail,
  };
}

function normalizePdfCallArgs(dossierOrOpts, maybeOptions) {
  if (maybeOptions !== undefined) {
    return {
      dossier: dossierOrOpts,
      brand: maybeOptions?.brand,
      capabilities: maybeOptions?.capabilities,
      PDFLib: maybeOptions?.PDFLib,
      lang: maybeOptions?.lang,
    };
  }
  if (dossierOrOpts && typeof dossierOrOpts === 'object' && ('dossier' in dossierOrOpts || 'PDFLib' in dossierOrOpts)) {
    return dossierOrOpts;
  }
  return { dossier: dossierOrOpts };
}

export async function generateWithdrawDossierPdf(dossierOrOpts, maybeOptions) {
  const { dossier, brand, capabilities, PDFLib, lang: explicitLang } = normalizePdfCallArgs(dossierOrOpts, maybeOptions);
  if (!PDFLib || !PDFLib.PDFDocument) {
    throw new Error('PDFLib instance is required to generate A4 PDF bytes.');
  }

  const caps = {
    tier: 'free',
    watermarkPdf: true,
    maxPdfPages: FREE_PAGE_CAP,
    maxPdfFindings: FREE_FINDING_CAP,
    allowUnlimitedBatch: false,
    allowFullRegister: false,
    allowWhiteLabel: false,
    ...(capabilities || {}),
  };

  const brandCheck = validateBrandConfig(brand || dossier?.brand || DEFAULT_BRAND_CONFIG);
  if (!brandCheck.ok) {
    throw new Error(brandCheck.errors.join(' | '));
  }

  const lang = normalizeLang(explicitLang || brandCheck.normalized.reportLang || dossier?.reportLang || 'en');
  const copy = PDF_COPY[lang];

  const activeBrand = caps.allowWhiteLabel
    ? { ...brandCheck.normalized, reportLang: lang }
    : {
        ...DEFAULT_BRAND_CONFIG,
        clientName: brandCheck.normalized.clientName || DEFAULT_BRAND_CONFIG.clientName,
        auditorName: brandCheck.normalized.auditorName || DEFAULT_BRAND_CONFIG.auditorName,
        contactEmail: DEFAULT_BRAND_CONFIG.contactEmail,
        projectTitle: copy.defaultPreviewTitle,
        agencyName: copy.defaultAgencyFree,
        logoDataUrl: '',
        reportLang: lang,
      };

  const fullBuilt = buildWithdrawDossier(dossier, activeBrand, {
    lang,
    generatedAt: dossier?.generatedAt || new Date().toISOString(),
  });
  const { includedPages, includedFindings } = sliceDossierForTier(fullBuilt, caps);

  const effectiveDossier = {
    ...fullBuilt,
    reportLang: lang,
    pages: includedPages,
    findings: includedFindings,
    pdfProfile: {
      tier: String(caps.tier || 'free'),
      lang,
      watermarkPdf: Boolean(caps.watermarkPdf),
      allowUnlimitedBatch: Boolean(caps.allowUnlimitedBatch),
      allowFullRegister: Boolean(caps.allowFullRegister),
      allowWhiteLabel: Boolean(caps.allowWhiteLabel),
      pagesIncluded: includedPages.length,
      totalPagesRecorded: fullBuilt.pages.length,
      findingsIncluded: includedFindings.length,
      totalFindingsDetected: fullBuilt.findings.length,
    },
  };
  const effectiveSha256 = await computeDossierSha256(effectiveDossier);

  const { PDFDocument, StandardFonts, rgb, degrees } = PDFLib;
  const { A4_WIDTH, A4_HEIGHT, MARGIN_X, CONTENT_WIDTH } = PDF_LAYOUT;
  const pdfDoc = await PDFDocument.create();
  pdfDoc.setTitle(sanitizeWinAnsi(activeBrand.projectTitle));
  pdfDoc.setAuthor(sanitizeWinAnsi(activeBrand.agencyName));
  pdfDoc.setSubject('EU Directive (EU) 2023/2673 Art. 11a & Germany \u00a7 356a / \u00a7 312k BGB Pre-Check');
  pdfDoc.setCreator(`${PRODUCT_NAME} v${PRODUCT_VERSION}`);

  const fonts = {
    regular: await pdfDoc.embedFont(StandardFonts.Helvetica),
    bold: await pdfDoc.embedFont(StandardFonts.HelveticaBold),
    mono: await pdfDoc.embedFont(StandardFonts.Courier),
  };

  const [pr, pg, pb] = hexToRgbTuple(activeBrand.primaryColor, [0.06, 0.16, 0.26]);
  const [ar, ag, ab] = hexToRgbTuple(activeBrand.accentColor, [0.05, 0.58, 0.53]);
  const colors = {
    primary: rgb(pr, pg, pb),
    accent: rgb(ar, ag, ab),
    tableHeaderBg: rgb(pr, pg, pb),
    ink: rgb(0.11, 0.14, 0.2),
    muted: rgb(0.36, 0.41, 0.49),
    border: rgb(0.84, 0.87, 0.91),
    zebraBg: rgb(0.97, 0.98, 0.99),
    softBox: rgb(0.95, 0.97, 0.99),
    noticeBg: rgb(0.99, 0.97, 0.92),
    noticeBorder: rgb(0.85, 0.65, 0.2),
    white: rgb(1, 1, 1),
    helpers: { rgb },
  };

  const ctx = createLayoutContext(pdfDoc, fonts, colors, activeBrand.projectTitle, activeBrand.agencyName);

  // --- Cover Banner ---
  let titleStartX = MARGIN_X;
  let embeddedLogo = null;
  let logoDrawW = 0;
  let logoDrawH = 0;
  if (caps.allowWhiteLabel && activeBrand.logoDataUrl) {
    const m = /^data:(image\/(?:png|jpeg));base64,([A-Za-z0-9+/=\r\n]+)$/.exec(activeBrand.logoDataUrl);
    if (m) {
      const imgBytes = decodeBase64ToBytes(m[2]);
      embeddedLogo = m[1] === 'image/png' ? await pdfDoc.embedPng(imgBytes) : await pdfDoc.embedJpg(imgBytes);
      const scale = Math.min(52 / embeddedLogo.width, 52 / embeddedLogo.height, 1);
      logoDrawW = embeddedLogo.width * scale;
      logoDrawH = embeddedLogo.height * scale;
      titleStartX = MARGIN_X + logoDrawW + 14;
    }
  }

  const titleMaxW = Math.min(A4_WIDTH - MARGIN_X - titleStartX - 4, 544.5 - titleStartX);
  const titleLines = wrapTextByWidth(activeBrand.projectTitle, fonts.bold, 16.4, titleMaxW);
  const titleLineH = 21.0;
  const bannerH = Math.max(92, 46 + titleLines.length * titleLineH);
  ctx.page.drawRectangle({ x: 0, y: A4_HEIGHT - bannerH, width: A4_WIDTH, height: bannerH, color: colors.primary });

  if (embeddedLogo) {
    ctx.page.drawImage(embeddedLogo, {
      x: MARGIN_X,
      y: A4_HEIGHT - bannerH / 2 - logoDrawH / 2,
      width: logoDrawW,
      height: logoDrawH,
    });
  }

  let titleY = A4_HEIGHT - 32;
  for (const line of titleLines) {
    ctx.page.drawText(line, { x: titleStartX, y: titleY, size: 16.4, font: fonts.bold, color: colors.white });
    titleY -= titleLineH;
  }
  const subLines = wrapTextByWidth(`${activeBrand.agencyName}  |  ${copy.bannerSub}`, fonts.regular, 8.2, titleMaxW);
  ctx.page.drawText(subLines[0], {
    x: titleStartX,
    y: A4_HEIGHT - bannerH + 12,
    size: 8.2,
    font: fonts.regular,
    color: rgb(0.9, 0.95, 1),
  });
  ctx.y = A4_HEIGHT - bannerH - 14;

  // --- Metadata & Scope Box ({ redact: false } ONLY when activeBrand.contactEmail passes isStrictSafeContactEmail) ---
  const modeLabel = caps.allowWhiteLabel ? copy.modeWhiteLabel : caps.tier === 'solo' ? copy.modeSolo : copy.modeFree;
  const rawMetaRows = [
    { text: `${copy.preparedBy}: ${activeBrand.agencyName}   |   ${copy.auditor}: ${activeBrand.auditorName}`, redact: true },
    { text: `${copy.client}: ${activeBrand.clientName}`, redact: true },
    buildContactMetaRow(activeBrand.contactEmail, lang),
    {
      text: `${copy.batch}: ${fullBuilt.batchName}   |   ${copy.langLabel}: ${lang.toUpperCase()}`,
      redact: true,
    },
    {
      text: `${copy.ruleDb}: ${fullBuilt.dictionaryUpdatedAt} (${fullBuilt.ruleDbMeta.ruleCount} rules / ${fullBuilt.ruleDbMeta.signatureCount} sigs)   |   ${copy.primaryUrl}: ${fullBuilt.targetUrl || 'n/a'}`,
      redact: true,
    },
    { text: `${copy.reportMode}: ${modeLabel}   |   ${copy.generated}: ${fullBuilt.generatedAt}`, redact: true },
  ];
  if (caps.allowWhiteLabel && activeBrand.reportNotes) {
    rawMetaRows.push({ text: `${copy.auditNotes}: ${activeBrand.reportNotes}`, redact: true });
  }
  const wrappedMetaLines = [];
  for (const row of rawMetaRows) {
    wrappedMetaLines.push(...wrapTextByWidth(row.text, fonts.regular, 8.2, CONTENT_WIDTH - 24, { redact: row.redact }));
  }
  const metaBoxH = wrappedMetaLines.length * 11.6 + 14;
  ctx.page.drawRectangle({
    x: MARGIN_X,
    y: ctx.y - metaBoxH,
    width: CONTENT_WIDTH,
    height: metaBoxH,
    color: colors.softBox,
    borderColor: colors.border,
    borderWidth: 0.8,
  });
  let my = ctx.y - 15;
  for (const line of wrappedMetaLines) {
    ctx.page.drawText(line, { x: MARGIN_X + 10, y: my, size: 8.2, font: fonts.regular, color: colors.ink });
    my -= 11.6;
  }
  ctx.y -= metaBoxH + 14;

  // --- Executive KPI Cards ---
  ctx.drawSectionHeading(copy.secExec, 96);
  const s = fullBuilt.summary;
  const scoreCol =
    fullBuilt.score >= 85
      ? rgb(0.06, 0.46, 0.34)
      : fullBuilt.score >= 60
        ? rgb(0.76, 0.25, 0.05)
        : rgb(0.72, 0.11, 0.11);
  const kpis = [
    [copy.kpiScore, `${fullBuilt.score}/100 (${fullBuilt.grade})`, scoreCol],
    [copy.kpiPages, `${s.auditedPages}/${s.totalPages} (${s.passingPages} Pass)`, colors.primary],
    [copy.kpiFindings, `${s.totalFindings} (${s.critical}C / ${s.high}H)`, s.critical > 0 ? rgb(0.72, 0.11, 0.11) : colors.accent],
    [
      copy.kpiButtons,
      `${s.missingWithdrawalPages} WD / ${s.missingCancellationPages} ${lang === 'de' ? 'K\u00fcnd.' : 'Cancel'}`,
      s.missingWithdrawalPages + s.missingCancellationPages > 0 ? rgb(0.72, 0.11, 0.11) : colors.accent,
    ],
  ];
  const cardGap = 10;
  const cardW = (CONTENT_WIDTH - cardGap * 3) / 4;
  const cardH = 52;
  ctx.ensureSpace(cardH + 20);
  kpis.forEach(([label, val, col], idx) => {
    const cx = MARGIN_X + idx * (cardW + cardGap);
    ctx.page.drawRectangle({ x: cx, y: ctx.y - cardH, width: cardW, height: cardH, color: colors.white, borderColor: colors.border, borderWidth: 1 });
    ctx.page.drawRectangle({ x: cx, y: ctx.y - 4, width: cardW, height: 4, color: col });
    const valLines = wrapTextByWidth(val, fonts.bold, 10.6, cardW - 12);
    ctx.page.drawText(valLines[0], { x: cx + 6, y: ctx.y - 27, size: 10.6, font: fonts.bold, color: col });
    const lblLines = wrapTextByWidth(label, fonts.regular, 7.8, cardW - 12);
    ctx.page.drawText(lblLines[0], { x: cx + 6, y: ctx.y - 43, size: 7.8, font: fonts.regular, color: colors.muted });
  });
  ctx.y -= cardH + 10;

  const summaryLine =
    lang === 'de'
      ? `Signale -- Login-Schranken: ${s.loginWallPages} | Versteckt/Kontrast: ${s.hiddenControlPages} | Dark Patterns: ${s.darkPatternPages} | Abruf-Fehler: ${s.failedFetches}`
      : `Signals -- Login Walls: ${s.loginWallPages} | Hidden/Contrast: ${s.hiddenControlPages} | Dark Patterns: ${s.darkPatternPages} | Fetch Errors: ${s.failedFetches}`;
  const sevLine =
    lang === 'de'
      ? `Befunde -- Kritisch: ${s.critical} | Hoch: ${s.high} | Mittel: ${s.medium} | Hinweis: ${s.low} (Gesamt: ${s.totalFindings}) | Im PDF: ${includedPages.length} Seiten / ${includedFindings.length} Befunde`
      : `Findings -- Critical: ${s.critical} | High: ${s.high} | Medium: ${s.medium} | Low: ${s.low} (Total: ${s.totalFindings}) | In PDF: ${includedPages.length} Pages / ${includedFindings.length} Findings`;
  for (const rowTxt of [summaryLine, sevLine]) {
    const wrapped = wrapTextByWidth(rowTxt, fonts.bold, 8.1, CONTENT_WIDTH - 6);
    for (const ln of wrapped) {
      ctx.page.drawText(ln, { x: MARGIN_X, y: ctx.y - 10, size: 8.1, font: fonts.bold, color: colors.ink });
      ctx.y -= 12.0;
    }
  }
  ctx.y -= 6;

  // --- Mandatory Scope Boundary & Non-RDG Disclaimer Box ---
  const noticeLines = wrapTextByWidth(SCOPE_DISCLAIMER[lang], fonts.bold, 7.8, CONTENT_WIDTH - 24);
  const noticeH = noticeLines.length * 11.0 + 14;
  ctx.ensureSpace(noticeH + 12);
  ctx.page.drawRectangle({
    x: MARGIN_X,
    y: ctx.y - noticeH,
    width: CONTENT_WIDTH,
    height: noticeH,
    color: colors.noticeBg,
    borderColor: colors.noticeBorder,
    borderWidth: 0.9,
  });
  noticeLines.forEach((line, idx) => {
    ctx.page.drawText(line, {
      x: MARGIN_X + 10,
      y: ctx.y - 14 - idx * 11.0,
      size: 7.8,
      font: idx === 0 ? fonts.bold : fonts.regular,
      color: colors.ink,
    });
  });
  ctx.y -= noticeH + 14;

  // --- Table 1: Audited Pages Matrix (widths sum = 499.28) ---
  const pageCallout =
    !caps.allowUnlimitedBatch && fullBuilt.pages.length > includedPages.length
      ? copy.freePageCallout(includedPages.length, fullBuilt.pages.length)
      : '';
  ctx.drawTitledTable({
    title: copy.secMatrix,
    calloutText: pageCallout,
    columns: [
      { label: copy.colPage, width: 142 },
      { label: copy.colWd, width: 122 },
      { label: copy.colCancel, width: 124 },
      { label: copy.colStatus, width: 111.28 },
    ],
    rows: includedPages.map((p) => {
      const wdCell = p.fetchFailed
        ? 'Fetch Failed'
        : p.pageRole === 'withdrawal_form'
          ? `Step 2: ${p.hasWithdrawalConfirm ? 'OK' : 'DEFECT'}`
          : `Entry: ${p.hasVisibleWithdrawalEntry ? 'VISIBLE' : 'MISSING'}\nLogin: ${p.hasLoginWall ? 'WALL' : 'OK'}`;
      const cancelCell = p.fetchFailed
        ? 'Skipped'
        : p.pageRole === 'cancellation_form'
          ? `Step 2: ${p.hasCancellationConfirm ? 'OK' : 'DEFECT'}`
          : `${p.hasSubscriptionCues ? (p.hasVisibleCancellationEntry ? 'Sub: VISIBLE' : 'Sub: MISSING') : 'Sub: N/A'}\nUI: ${p.hasHiddenOrLowContrastControl ? 'HIDDEN/LOW' : 'OK'}`;
      return [
        `#${p.pageNumber}: ${p.title}\n(${p.pageRole})`,
        wdCell,
        cancelCell,
        `[${String(p.status).toUpperCase()}] ${p.pageScore}/100\n(${p.criticalCount}C/${p.highCount}H/${p.mediumCount}M/${p.lowCount}L)`,
      ];
    }),
    opts: { boldFirstCol: true },
  });

  // --- Table 2: Detected Storefront & Billing Stack ---
  if (fullBuilt.signals.length > 0) {
    ctx.drawTitledTable({
      title: copy.secSignals,
      columns: [
        { label: copy.colPlat, width: 180 },
        { label: copy.colCat, width: 138 },
        { label: copy.colSigId, width: 114 },
        { label: copy.colPages, width: 67.28 },
      ],
      rows: fullBuilt.signals.map((sig) => [sig.name, sig.category, sig.id, String(sig.count || 1)]),
      opts: { boldFirstCol: true },
    });
  }

  // --- Prioritized Technical Findings & Remediation Register ---
  const findingsCallout =
    !caps.allowFullRegister && fullBuilt.findings.length > includedFindings.length
      ? copy.freeFindCallout(includedFindings.length, fullBuilt.findings.length)
      : '';
  ctx.drawSectionHeading(copy.secFindings, 92);
  if (findingsCallout) {
    const cLines = wrapTextByWidth(findingsCallout, fonts.bold, 8.2, CONTENT_WIDTH - 6);
    ctx.ensureSpace(cLines.length * 11.8 + 72);
    cLines.forEach((ln, i) => {
      ctx.page.drawText(ln, { x: MARGIN_X, y: ctx.y - 10 - i * 11.8, size: 8.2, font: fonts.bold, color: rgb(0.65, 0.2, 0.1) });
    });
    ctx.y -= cLines.length * 11.8 + 8;
  }

  if (includedFindings.length === 0) {
    const emptyLines = wrapTextByWidth(copy.emptyFindings, fonts.regular, 8.4, CONTENT_WIDTH - 6);
    ctx.ensureSpace(emptyLines.length * 11.8 + 12);
    emptyLines.forEach((ln, i) => {
      ctx.page.drawText(ln, { x: MARGIN_X, y: ctx.y - 12 - i * 11.8, size: 8.4, font: fonts.regular, color: colors.ink });
    });
    ctx.y -= emptyLines.length * 11.8 + 10;
  } else {
    for (const f of includedFindings) {
      const loc = getLocalizedRule(f.ruleId || f.code, lang);
      const sevLabel = String(f.severity || 'medium').toUpperCase();
      const [sr, sg, sb] = SEVERITY_RGB[f.severity] || SEVERITY_RGB.medium;
      const cardTextW = CONTENT_WIDTH - 24;
      const headerLines = wrapTextByWidth(`${f.id} [${sevLabel}] ${f.code} ${loc?.title || f.title}`, fonts.bold, 9.8, cardTextW);
      const metaLines = wrapTextByWidth(
        `#${f.pageNumber || 1}: ${f.pageTitle} (${f.pageId})  |  ${copy.anchor}: ${loc?.statutoryAnchor || f.statutoryAnchor}`,
        fonts.bold,
        7.9,
        cardTextW
      );
      const evLines = wrapTextByWidth(`${copy.observed}: ${f.evidence}`, fonts.regular, 8.0, cardTextW);
      const remLines = wrapTextByWidth(`${copy.action}: ${loc?.remediation || f.remediation}`, fonts.regular, 8.0, cardTextW);

      const cardHCalc =
        11 + headerLines.length * 12.2 + metaLines.length * 10.9 + evLines.length * 10.9 + remLines.length * 10.9 + 9;
      ctx.ensureSpace(cardHCalc + 8);
      ctx.page.drawRectangle({
        x: MARGIN_X,
        y: ctx.y - cardHCalc,
        width: CONTENT_WIDTH,
        height: cardHCalc,
        color: colors.white,
        borderColor: colors.border,
        borderWidth: 0.8,
      });
      ctx.page.drawRectangle({ x: MARGIN_X, y: ctx.y - cardHCalc, width: 4, height: cardHCalc, color: rgb(sr, sg, sb) });

      let cy = ctx.y - 14;
      for (const ln of headerLines) {
        ctx.page.drawText(ln, { x: MARGIN_X + 10, y: cy, size: 9.8, font: fonts.bold, color: rgb(sr, sg, sb) });
        cy -= 12.2;
      }
      for (const ln of metaLines) {
        ctx.page.drawText(ln, { x: MARGIN_X + 10, y: cy, size: 7.9, font: fonts.bold, color: colors.ink });
        cy -= 10.9;
      }
      for (const ln of evLines) {
        ctx.page.drawText(ln, { x: MARGIN_X + 10, y: cy, size: 8.0, font: fonts.regular, color: colors.ink });
        cy -= 10.9;
      }
      for (const ln of remLines) {
        ctx.page.drawText(ln, { x: MARGIN_X + 10, y: cy, size: 8.0, font: fonts.regular, color: colors.muted });
        cy -= 10.9;
      }
      ctx.y -= cardHCalc + 8;
    }
  }

  // --- Full-Mode Appendix: Verified Statutory Reference Notes ---
  if (caps.allowFullRegister) {
    const regRows = Object.values(REGULATORY_REFERENCE_PROFILES).map((r) => [
      lang === 'de' ? r.labelDe : r.labelEn,
      r.effectiveDate,
      `${r.anchorRef} -- ${lang === 'de' ? r.noteDe : r.noteEn}`,
    ]);
    ctx.drawTitledTable({
      title: copy.secAppendix,
      columns: [
        { label: copy.colStatRule, width: 146 },
        { label: copy.colEff, width: 64 },
        { label: copy.colNote, width: 289.28 },
      ],
      rows: regRows,
      opts: { boldFirstCol: true },
    });
  }

  // --- Footers & Optional Free Preview Watermark ---
  const pages = pdfDoc.getPages();
  const totalPages = pages.length;
  const footerNotice = wrapTextByWidth(copy.footerNotice, fonts.regular, 7.6, CONTENT_WIDTH - 6)[0];

  for (let pIdx = 0; pIdx < totalPages; pIdx += 1) {
    const pgObj = pages[pIdx];
    pgObj.drawLine({
      start: { x: MARGIN_X, y: 50 },
      end: { x: A4_WIDTH - MARGIN_X, y: 50 },
      thickness: 0.6,
      color: colors.border,
    });
    const fpText = wrapTextByWidth(`SHA-256: ${effectiveSha256}`, fonts.mono, 7.6, CONTENT_WIDTH - 80, {
      redact: false,
    })[0];
    pgObj.drawText(fpText, { x: MARGIN_X, y: 36, size: 7.6, font: fonts.mono, color: colors.muted });
    const pageNumText = copy.pageOf(pIdx + 1, totalPages);
    const pageNumW = fonts.bold.widthOfTextAtSize(pageNumText, 7.9);
    pgObj.drawText(pageNumText, {
      x: Math.min(A4_WIDTH - MARGIN_X - pageNumW - 4, 544.5 - pageNumW),
      y: 36,
      size: 7.9,
      font: fonts.bold,
      color: colors.ink,
    });
    pgObj.drawText(footerNotice, { x: MARGIN_X, y: 22, size: 7.6, font: fonts.regular, color: colors.muted });

    if (caps.watermarkPdf === true) {
      pgObj.drawText(copy.watermark, {
        x: 56,
        y: 256,
        size: 20,
        font: fonts.bold,
        color: rgb(0.55, 0.58, 0.65),
        opacity: 0.16,
        rotate: degrees(40),
      });
    }
  }

  const pdfBytes = await pdfDoc.save();
  return {
    pdfBytes,
    bytes: pdfBytes,
    pageCount: totalPages,
    reportLang: lang,
    effectiveSha256,
    fingerprintSha256: effectiveSha256,
    sha256: effectiveSha256,
    effectiveDossier,
  };
}

export const generateWithdrawPdfBytes = generateWithdrawDossierPdf;
