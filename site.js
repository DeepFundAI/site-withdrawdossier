import { DEFAULT_BRAND_CONFIG, FIELD_LIMITS, buildWithdrawDossier, normalizeWithdrawBatch, validateBrandConfig, validateWithdrawBatchInput } from './core/withdraw-dossier-model.js';
import { PLATFORM_SIGNATURES, RULE_CATALOG } from './core/withdraw-rule-db.js';
import { exportWithdrawPageMatrixCsv, exportRemediationRegisterCsv } from './core/csv-exporter.js';
import { getTierCapabilities } from './core/license-guard.js';
import { generateWithdrawDossierPdf } from './core/pdf-dossier.js';
import { createSampleWithdrawSnapshot } from './core/sample-dossier.js';

const state = { logoDataUrl: '', reportLang: 'en', snapshot: createSampleWithdrawSnapshot(), dossier: null };
const esc = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

function setStatus(msg, isErr = false) {
  const el = document.getElementById('wbStatus');
  el.textContent = String(msg || '');
  el.className = isErr ? 'status err' : 'status';
}
function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename; document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}
function currentBrand() {
  return {
    ...DEFAULT_BRAND_CONFIG,
    agencyName: document.getElementById('wbAgencyName').value,
    clientName: document.getElementById('wbClientName').value,
    auditorName: document.getElementById('wbAuditorName').value,
    contactEmail: document.getElementById('wbContactEmail').value,
    primaryColor: document.getElementById('wbPrimaryHex').value,
    logoDataUrl: state.logoDataUrl,
    reportLang: state.reportLang,
  };
}
const currentCaps = () => getTierCapabilities({ offlineAgencyPreview: document.getElementById('wbAgencyToggle').checked, checkoutEnabled: false });

function validateBrandUi() {
  const check = validateBrandConfig(currentBrand());
  const errEl = document.getElementById('wbBrandErrors');
  errEl.textContent = check.ok ? '' : check.errors.join(' ');
  errEl.classList.toggle('hidden', check.ok);
  return check;
}
function tagFor(val) {
  const v = String(val || 'low').toLowerCase();
  if (v === 'pass' || v === 'ok') return '<span class="tag tag-ok">PASS</span>';
  if (v === 'medium' || v === 'warn') return `<span class="tag tag-medium">${esc(v.toUpperCase())}</span>`;
  if (v === 'high') return '<span class="tag tag-high">HIGH</span>';
  if (v === 'critical' || v === 'fail' || v === 'fetch_failed') return `<span class="tag tag-critical">${esc(v.toUpperCase())}</span>`;
  return `<span class="tag tag-low">${esc(v.toUpperCase())}</span>`;
}

function renderTables() {
  const d = state.dossier, s = d.summary, caps = currentCaps();
  document.getElementById('wbPages').textContent = String(s.totalPages);
  document.getElementById('wbScore').textContent = `${d.score} (${d.grade})`;
  document.getElementById('wbCritical').textContent = String(s.critical);
  document.getElementById('wbFindings').textContent = String(s.totalFindings);
  const pdfShown = caps.allowUnlimitedBatch ? s.totalPages : Math.min(s.totalPages, caps.maxPdfPages);
  document.getElementById('wbTierCap').textContent = `${pdfShown} / ${s.totalPages}`;

  const pageRows = d.pages.map((p) => {
    const wdTxt = p.pageRole === 'withdrawal_form' ? (p.hasWithdrawalConfirm ? 'Step 2 OK' : 'Step 2 Defect') : (p.hasVisibleWithdrawalEntry ? 'Visible OK' : 'Missing');
    const cTxt = p.pageRole === 'cancellation_form' ? (p.hasCancellationConfirm ? 'Step 2 OK' : 'Step 2 Defect') : !p.hasSubscriptionCues ? 'N/A' : (p.hasVisibleCancellationEntry ? 'Visible OK' : 'Missing');
    return `<tr>
      <td><strong>#${p.pageNumber} &middot; ${esc(p.title)}</strong><div class="sub">${esc(p.pageRole)} &middot; ${esc(p.url)}</div></td>
      <td>&sect; 356a: <strong>${esc(wdTxt)}</strong><div class="sub">Login Wall: ${p.hasLoginWall ? 'BLOCKED' : 'OK'}</div></td>
      <td>&sect; 312k: <strong>${esc(cTxt)}</strong><div class="sub">Score: ${p.pageScore}/100</div></td>
      <td>${p.hasHiddenOrLowContrastControl ? '<strong>Hidden/Contrast Risk</strong>' : 'Clean'}<div class="sub">Dark Patterns: ${esc(p.darkPatternCount ?? 0)} &middot; Stack: ${esc(p.detectedPlatforms?.length ? p.detectedPlatforms.join(', ') : 'None')}</div></td>
      <td>${tagFor(p.fetchFailed ? 'fetch_failed' : p.status)}</td>
    </tr>`;
  }).join('');
  document.getElementById('wbPagesTable').innerHTML = `<table><thead><tr><th>Storefront / Flow Page</th><th>Withdrawal (&sect; 356a)</th><th>Cancellation (&sect; 312k)</th><th>Visibility &amp; Stack</th><th>Status</th></tr></thead><tbody>${pageRows}</tbody></table>`;

  const allFindings = d.findings || [];
  document.getElementById('wbFindingsMeta').textContent = `(Showing ${allFindings.length} deterministic findings in ${state.reportLang.toUpperCase()})`;
  const findRows = allFindings.map((f) => `<tr>
    <td><strong>${esc(f.id)}</strong><div class="sub"><code>${esc(f.code)}</code> &middot; ${esc(f.ruleId || '')}</div></td>
    <td>${tagFor(f.severity)}</td>
    <td>${esc(f.pageTitle || f.pageId)}</td>
    <td><strong>${esc(f.title)}</strong><div class="sub">${esc(f.statutoryAnchor)} &middot; ${esc(f.evidence)}</div></td>
    <td>${esc(f.remediation)}</td>
  </tr>`).join('');
  document.getElementById('wbFindingsTable').innerHTML = `<table><thead><tr><th>ID</th><th>Severity</th><th>Page</th><th>Finding &amp; PII-Scrubbed Evidence</th><th>Technical Remediation</th></tr></thead><tbody>${findRows}</tbody></table>`;
}

function rebuildAndRender() {
  state.dossier = buildWithdrawDossier(state.snapshot, currentBrand(), { lang: state.reportLang });
  renderTables();
}

function setupWorkbench() {
  document.getElementById('wbReportLang').value = state.reportLang;
  rebuildAndRender();

  document.getElementById('wbReportLang').addEventListener('change', (e) => {
    state.reportLang = e.target.value === 'de' ? 'de' : 'en';
    rebuildAndRender();
    setStatus(state.reportLang === 'de' ? 'Berichtssprache auf Deutsch (DE) umgestellt.' : 'Switched workbench report language to English (EN).');
  });
  document.getElementById('wbRegulatoryProfile').addEventListener('change', (e) => setStatus(`Reference anchor highlighted: ${e.target.value}.`));
  document.getElementById('wbAgencyToggle').addEventListener('change', () => renderTables());

  const lookupInput = document.getElementById('wbLookupInput'), lookupOut = document.getElementById('wbLookupOutput');
  lookupInput.addEventListener('input', () => {
    const q = lookupInput.value.trim().toLowerCase();
    if (!q) { lookupOut.textContent = 'Type an EU storefront/billing platform or Art. 11a / § 356a / § 312k rule to query the offline dictionary.'; lookupOut.className = 'status'; return; }
    const sigs = PLATFORM_SIGNATURES.filter((s) => s.name.toLowerCase().includes(q) || s.category.toLowerCase().includes(q) || s.id.toLowerCase().includes(q));
    if (sigs.length) { lookupOut.textContent = sigs.slice(0, 4).map((m) => `Matched ${m.name} (${m.category})`).join(' | '); lookupOut.className = 'status'; return; }
    const rule = RULE_CATALOG.find((r) => `${r.code} ${r.ruleId} ${r.title.en} ${r.title.de} ${r.statutoryAnchor.en} ${r.statutoryAnchor.de}`.toLowerCase().includes(q));
    lookupOut.textContent = rule ? `Rule ${rule.code} (${rule.ruleId}): ${rule.title[state.reportLang]} -- ${rule.statutoryAnchor[state.reportLang]}` : `No built-in platform signature or WD-01..WD-12 rule match for "${q}".`;
    lookupOut.className = 'status';
  });

  ['wbAgencyName', 'wbClientName', 'wbAuditorName', 'wbContactEmail', 'wbPrimaryHex'].forEach((id) => document.getElementById(id).addEventListener('input', () => validateBrandUi()));
  const logoInput = document.getElementById('wbLogoFile'), logoName = document.getElementById('wbLogoName'), removeBtn = document.getElementById('wbRemoveLogo');
  const clearBadLogo = (msg) => {
    state.logoDataUrl = ''; logoInput.value = ''; logoName.textContent = ''; removeBtn.classList.add('hidden');
    const errEl = document.getElementById('wbBrandErrors'); errEl.textContent = msg; errEl.classList.remove('hidden'); setStatus(msg, true);
  };
  logoInput.addEventListener('change', () => {
    const file = logoInput.files && logoInput.files[0]; if (!file) return;
    const mime = String(file.type || '').toLowerCase();
    if (!FIELD_LIMITS.logoAllowedMimes.includes(mime) || /\.svg$/i.test(file.name || '')) { clearBadLogo('BLOCKED: Only PNG or JPEG logos are permitted (SVG is rejected).'); return; }
    if (file.size === 0 || file.size > FIELD_LIMITS.logoMaxBytes) { clearBadLogo(`BLOCKED: Logo exceeds 250 KB limit (${file.size} bytes).`); return; }
    const reader = new FileReader();
    reader.onerror = () => clearBadLogo('BLOCKED: Failed to read logo file.');
    reader.onload = () => {
      const dataUrl = String(reader.result || '');
      const check = validateBrandConfig({ ...currentBrand(), logoDataUrl: dataUrl });
      if (!check.ok) { clearBadLogo(check.errors.join(' ')); return; }
      state.logoDataUrl = dataUrl; logoName.textContent = `Loaded: ${file.name} (${Math.round(file.size / 1024)} KB)`;
      removeBtn.classList.remove('hidden'); validateBrandUi(); setStatus(`Logo ready locally: ${file.name}.`);
    };
    reader.readAsDataURL(file);
  });
  removeBtn.addEventListener('click', () => { state.logoDataUrl = ''; logoInput.value = ''; logoName.textContent = ''; removeBtn.classList.add('hidden'); validateBrandUi(); setStatus('Logo removed.'); });

  const importInput = document.getElementById('wbImportJson');
  importInput.addEventListener('change', () => {
    const f = importInput.files && importInput.files[0]; if (!f) return;
    const reader = new FileReader();
    reader.onload = () => {
      try {
        const check = validateWithdrawBatchInput(JSON.parse(String(reader.result || '')));
        if (!check.ok) { setStatus(check.errors.join(' '), true); return; }
        state.snapshot = normalizeWithdrawBatch(check.normalized);
        rebuildAndRender(); setStatus(`Imported snapshot (${state.dossier.summary.totalPages} page(s), ${state.dossier.summary.totalFindings} finding(s)).`);
      } catch { setStatus('Invalid JSON file: failed to parse snapshot.', true); } finally { importInput.value = ''; }
    };
    reader.onerror = () => { setStatus('Failed to read JSON file locally.', true); importInput.value = ''; };
    reader.readAsText(f);
  });

  document.getElementById('wbDownloadPdf').addEventListener('click', async () => {
    const btn = document.getElementById('wbDownloadPdf'); btn.disabled = true;
    try {
      const check = validateBrandUi(); if (!check.ok) throw new Error(check.errors.join(' '));
      const caps = currentCaps();
      const res = await generateWithdrawDossierPdf(state.dossier, { brand: check.normalized, capabilities: caps, PDFLib: globalThis.PDFLib, lang: state.reportLang });
      const bytes = res.pdfBytes || res.bytes, sha = res.effectiveSha256 || res.fingerprintSha256 || res.sha256 || '';
      const suffix = caps.allowWhiteLabel ? 'agency-whitelabel' : 'free-preview';
      downloadBlob(new Blob([bytes], { type: 'application/pdf' }), `withdrawdossier-${state.reportLang}-${suffix}.pdf`);
      setStatus(`Downloaded ${state.reportLang.toUpperCase()} ${suffix} PDF (${bytes.length} bytes, SHA-256: ${sha.slice(0, 12)}...).`);
    } catch (err) { setStatus(String(err?.message || err), true); } finally { btn.disabled = false; }
  });
  const exportCsv = (kind, btnId) => {
    const btn = document.getElementById(btnId); btn.disabled = true;
    try {
      const caps = currentCaps(); if (!caps.allowCsvExport) throw new Error('Enable EU Agency White-Label Preview above to unlock CSV exports.');
      const csv = kind === 'pages' ? exportWithdrawPageMatrixCsv(state.dossier, { lang: state.reportLang }) : exportRemediationRegisterCsv(state.dossier, { lang: state.reportLang });
      const name = kind === 'pages' ? `withdrawdossier-${state.reportLang}-page-matrix.csv` : `withdrawdossier-${state.reportLang}-remediation.csv`;
      downloadBlob(new Blob([csv], { type: 'text/csv;charset=utf-8' }), name);
      setStatus(`Downloaded ${name} (${csv.length} chars, UTF-8 BOM).`);
    } catch (err) { setStatus(String(err?.message || err), true); } finally { btn.disabled = false; }
  };
  document.getElementById('wbDownloadPageCsv').addEventListener('click', () => exportCsv('pages', 'wbDownloadPageCsv'));
  document.getElementById('wbDownloadRemCsv').addEventListener('click', () => exportCsv('remediation', 'wbDownloadRemCsv'));
  window.__WITHDRAWDOSSIER_WORKBENCH_READY__ = true;
}
setupWorkbench();
