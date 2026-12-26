/**
 * Pure-local A4 PDF layout & WinAnsi geometry utilities for WithdrawDossier Local v1.0.1.
 * Zero DOM dependencies, zero network calls, 100% ASCII source.
 *
 * Guarantees:
 * - Preserves German WinAnsi Latin-1 characters (ae/oe/ue/ss/section/EUR via \uXXXX) verbatim with zero mojibake.
 * - Exact font.widthOfTextAtSize wrapping (MARGIN_X=48, CONTENT_WIDTH=499.28 -> maxRightX1 <= 545.5pt).
 * - minFont >= 7.6pt, 0 overlaps, mandatory keepWithNext pre-measurement (0 orphan headers/sections).
 */
import { redactSensitiveSnippets } from './withdraw-analyzer.js';

export const PDF_LAYOUT = Object.freeze({
  A4_WIDTH: 595.28,
  A4_HEIGHT: 841.89,
  MARGIN_X: 48,
  CONTENT_WIDTH: 595.28 - 96,
  TOP_START_Y: 788,
  CONTINUATION_TOP_Y: 758,
  BOTTOM_SAFE_Y: 68,
});

export const SEVERITY_RGB = Object.freeze({
  critical: [0.72, 0.11, 0.11],
  high: [0.76, 0.25, 0.05],
  medium: [0.63, 0.38, 0.03],
  low: [0.16, 0.38, 0.56],
});

// Preserve native WinAnsi characters: \u00e4 \u00f6 \u00fc \u00c4 \u00d6 \u00dc \u00df \u00a7 \u20ac
const WINANSI_MAP = new Map([
  ['\u2018', "'"], ['\u2019', "'"], ['\u201A', "'"],
  ['\u201C', '"'], ['\u201D', '"'], ['\u201E', '"'],
  ['\u2013', '-'], ['\u2014', '--'], ['\u2010', '-'], ['\u2011', '-'], ['\u2212', '-'],
  ['\u2026', '...'], ['\u2192', '->'], ['\u2190', '<-'], ['\u2194', '<->'],
  ['\u2265', '>='], ['\u2264', '<='], ['\u2260', '!='],
  ['\u00D7', 'x'], ['\u00F7', '/'],
  ['\u2022', '*'], ['\u00B7', '*'], ['\u25AA', '*'],
  ['\u2713', '[OK]'], ['\u2714', '[OK]'], ['\u2717', '[X]'], ['\u2718', '[X]'],
  ['\u2122', '(TM)'], ['\u00A0', ' '],
  ['\u200B', ''], ['\u200C', ''], ['\u200D', ''], ['\uFEFF', ''],
]);

export function sanitizeWinAnsi(input, { redact = true } = {}) {
  if (input === null || input === undefined) return '';
  const sourceStr = redact ? redactSensitiveSnippets(String(input)) : String(input);
  const raw = sourceStr.replace(/\r\n/g, '\n').replace(/\u000d/g, '\n').replace(/\t/g, '  ');
  let out = '';
  for (const ch of raw) {
    if (WINANSI_MAP.has(ch)) {
      out += WINANSI_MAP.get(ch);
      continue;
    }
    const code = ch.codePointAt(0);
    if (code === 0x0a) out += '\n';
    else if (code === 0x20ac) out += '\u20ac';
    else if ((code >= 0x20 && code <= 0x7e) || (code >= 0xa1 && code <= 0xff)) out += ch;
    else if (code < 0x20) out += ' ';
    else out += `[U+${code.toString(16).toUpperCase().padStart(4, '0')}]`;
  }
  return out;
}

function breakLongToken(token, font, fontSize, maxWidth) {
  const pieces = [];
  let chunk = '';
  for (const ch of token) {
    if (!chunk) chunk = ch;
    else if (font.widthOfTextAtSize(chunk + ch, fontSize) <= maxWidth) chunk += ch;
    else {
      pieces.push(chunk);
      chunk = ch;
    }
  }
  if (chunk) pieces.push(chunk);
  return pieces;
}

export function wrapTextByWidth(text, font, fontSize, maxWidth, opts = {}) {
  const safeMax = Math.max(12, Number(maxWidth) || 12);
  const safe = sanitizeWinAnsi(text, opts);
  const paragraphs = safe.split('\n');
  const lines = [];

  for (const para of paragraphs) {
    if (!para.trim()) {
      lines.push('');
      continue;
    }
    const words = para.trim().split(/\s+/);
    let current = '';
    for (const word of words) {
      const candidate = current ? `${current} ${word}` : word;
      if (font.widthOfTextAtSize(candidate, fontSize) <= safeMax) {
        current = candidate;
      } else if (!current) {
        const chunks = breakLongToken(word, font, fontSize, safeMax);
        for (let i = 0; i < chunks.length - 1; i += 1) lines.push(chunks[i]);
        current = chunks[chunks.length - 1] || '';
      } else {
        lines.push(current);
        if (font.widthOfTextAtSize(word, fontSize) <= safeMax) {
          current = word;
        } else {
          const chunks = breakLongToken(word, font, fontSize, safeMax);
          for (let i = 0; i < chunks.length - 1; i += 1) lines.push(chunks[i]);
          current = chunks[chunks.length - 1] || '';
        }
      }
    }
    if (current) lines.push(current);
  }
  return lines.length > 0 ? lines : [''];
}

export function hexToRgbTuple(hex, fallback = [0.06, 0.16, 0.26]) {
  const m = /^#([0-9A-Fa-f]{2})([0-9A-Fa-f]{2})([0-9A-Fa-f]{2})$/.exec(String(hex || ''));
  if (!m) return fallback;
  return [parseInt(m[1], 16) / 255, parseInt(m[2], 16) / 255, parseInt(m[3], 16) / 255];
}

export function decodeBase64ToBytes(base64Str) {
  const clean = base64Str.replace(/[\r\n\s]/g, '');
  if (typeof Buffer !== 'undefined') return new Uint8Array(Buffer.from(clean, 'base64'));
  const binary = atob(clean);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export function createLayoutContext(pdfDoc, fonts, colors, headerTitle, agencyLabel) {
  const { A4_WIDTH, A4_HEIGHT, MARGIN_X, CONTENT_WIDTH, TOP_START_Y, CONTINUATION_TOP_Y, BOTTOM_SAFE_Y } = PDF_LAYOUT;
  const { rgb } = colors.helpers;

  const TABLE_HEADER_SIZE = 8.3;
  const TABLE_CELL_SIZE = 7.9;
  const TABLE_LINE_H = 10.6;
  const TABLE_PAD_X = 5;
  const TABLE_PAD_Y = 5;
  const TABLE_HEADER_H = 22;

  function measureTableRow(row, columns, opts = {}) {
    const wrappedCells = columns.map((col, cIdx) => {
      const cellFont = cIdx === 0 && opts.boldFirstCol ? fonts.bold : fonts.regular;
      return wrapTextByWidth(row[cIdx] ?? '', cellFont, TABLE_CELL_SIZE, col.width - TABLE_PAD_X * 2 - 4);
    });
    const maxLines = Math.max(1, ...wrappedCells.map((ls) => ls.length));
    const rowH = maxLines * TABLE_LINE_H + TABLE_PAD_Y * 2;
    return { wrappedCells, rowH };
  }

  return {
    pdfDoc,
    fonts,
    colors,
    page: pdfDoc.addPage([A4_WIDTH, A4_HEIGHT]),
    y: TOP_START_Y,
    addPage() {
      this.page = pdfDoc.addPage([A4_WIDTH, A4_HEIGHT]);
      this.page.drawRectangle({ x: 0, y: A4_HEIGHT - 44, width: A4_WIDTH, height: 44, color: colors.primary });
      const leftLines = wrapTextByWidth(agencyLabel, fonts.bold, 10.2, CONTENT_WIDTH * 0.45);
      this.page.drawText(leftLines[0], {
        x: MARGIN_X,
        y: A4_HEIGHT - 27,
        size: 10.2,
        font: fonts.bold,
        color: colors.white,
      });
      const rightLines = wrapTextByWidth(headerTitle, fonts.regular, 8.1, CONTENT_WIDTH * 0.50);
      const rightText = rightLines[0];
      const rightW = fonts.regular.widthOfTextAtSize(rightText, 8.1);
      this.page.drawText(rightText, {
        x: Math.min(A4_WIDTH - MARGIN_X - rightW - 4, 544.5 - rightW),
        y: A4_HEIGHT - 26,
        size: 8.1,
        font: fonts.regular,
        color: rgb(0.9, 0.95, 1),
      });
      this.y = CONTINUATION_TOP_Y;
    },
    ensureSpace(neededHeight) {
      if (this.y - neededHeight < BOTTOM_SAFE_Y) {
        this.addPage();
        return true;
      }
      return false;
    },
    drawSectionHeading(title, minFollowHeight = 56) {
      this.ensureSpace(Math.max(72, 28 + minFollowHeight));
      this._renderSectionHeading(title);
    },
    _renderSectionHeading(title) {
      this.page.drawRectangle({ x: MARGIN_X, y: this.y - 18, width: 4, height: 16, color: colors.accent });
      const lines = wrapTextByWidth(title, fonts.bold, 11.8, CONTENT_WIDTH - 18);
      this.page.drawText(lines[0], {
        x: MARGIN_X + 10,
        y: this.y - 14,
        size: 11.8,
        font: fonts.bold,
        color: colors.ink,
      });
      this.y -= 28;
    },
    drawTitledTable({ title, calloutText = '', calloutColor = null, columns, rows, opts = {} }) {
      const safeRows = Array.isArray(rows) ? rows : [];
      const calloutLines = calloutText ? wrapTextByWidth(calloutText, fonts.bold, 8.2, CONTENT_WIDTH - 6) : [];
      const calloutH = calloutLines.length > 0 ? calloutLines.length * 11.8 + 8 : 0;
      const firstRowH = safeRows.length > 0 ? measureTableRow(safeRows[0], columns, opts).rowH : 26;
      const headerPlusFirstRow = Math.max(72, TABLE_HEADER_H + firstRowH + 16);
      const minAtomicBlock = 28 + calloutH + headerPlusFirstRow;

      this.ensureSpace(minAtomicBlock);
      this._renderSectionHeading(title);

      if (calloutLines.length > 0) {
        const cCol = calloutColor || rgb(0.65, 0.2, 0.1);
        calloutLines.forEach((ln, i) => {
          this.page.drawText(ln, {
            x: MARGIN_X,
            y: this.y - 10 - i * 11.8,
            size: 8.2,
            font: fonts.bold,
            color: cCol,
          });
        });
        this.y -= calloutH;
      }

      if (safeRows.length === 0) {
        const emptyLines = wrapTextByWidth(opts.emptyMessage || 'No items recorded for this section.', fonts.regular, 8.4, CONTENT_WIDTH - 6);
        emptyLines.forEach((ln, i) => {
          this.page.drawText(ln, { x: MARGIN_X, y: this.y - 12 - i * 11.8, size: 8.4, font: fonts.regular, color: colors.muted });
        });
        this.y -= emptyLines.length * 11.8 + 12;
        return;
      }
      this.drawTable(columns, safeRows, opts);
    },
    drawTable(columns, rows, opts = {}) {
      if (!Array.isArray(rows) || rows.length === 0) return;

      const drawHeaderForRow = (upcomingRow) => {
        const upcomingH = upcomingRow ? measureTableRow(upcomingRow, columns, opts).rowH : 26;
        const required = Math.max(72, TABLE_HEADER_H + upcomingH + 16);
        this.ensureSpace(required);
        this.page.drawRectangle({
          x: MARGIN_X,
          y: this.y - TABLE_HEADER_H,
          width: CONTENT_WIDTH,
          height: TABLE_HEADER_H,
          color: colors.tableHeaderBg,
        });
        let cx = MARGIN_X;
        for (const col of columns) {
          const hLines = wrapTextByWidth(col.label, fonts.bold, TABLE_HEADER_SIZE, col.width - TABLE_PAD_X * 2 - 4);
          this.page.drawText(hLines[0], {
            x: cx + TABLE_PAD_X,
            y: this.y - 14.5,
            size: TABLE_HEADER_SIZE,
            font: fonts.bold,
            color: colors.white,
          });
          cx += col.width;
        }
        this.y -= TABLE_HEADER_H;
      };

      drawHeaderForRow(rows[0]);
      for (let rIdx = 0; rIdx < rows.length; rIdx += 1) {
        const row = rows[rIdx];
        const { wrappedCells, rowH } = measureTableRow(row, columns, opts);
        if (this.y - rowH < BOTTOM_SAFE_Y) {
          this.addPage();
          drawHeaderForRow(row);
        }
        if (rIdx % 2 === 1) {
          this.page.drawRectangle({ x: MARGIN_X, y: this.y - rowH, width: CONTENT_WIDTH, height: rowH, color: colors.zebraBg });
        }
        this.page.drawLine({
          start: { x: MARGIN_X, y: this.y - rowH },
          end: { x: MARGIN_X + CONTENT_WIDTH, y: this.y - rowH },
          thickness: 0.5,
          color: colors.border,
        });
        let cx = MARGIN_X;
        for (let cIdx = 0; cIdx < columns.length; cIdx += 1) {
          const cellFont = cIdx === 0 && opts.boldFirstCol ? fonts.bold : fonts.regular;
          const lines = wrappedCells[cIdx];
          for (let lIdx = 0; lIdx < lines.length; lIdx += 1) {
            this.page.drawText(lines[lIdx], {
              x: cx + TABLE_PAD_X,
              y: this.y - TABLE_PAD_Y - TABLE_CELL_SIZE - lIdx * TABLE_LINE_H,
              size: TABLE_CELL_SIZE,
              font: cellFont,
              color: colors.ink,
            });
          }
          cx += columns[cIdx].width;
        }
        this.y -= rowH;
      }
      this.y -= 12;
    },
  };
}
