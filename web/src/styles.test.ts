import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const SRC_DIR = dirname(fileURLToPath(import.meta.url));
const WEB_DIR = resolve(SRC_DIR, '..');

const stylesCss = readFileSync(resolve(SRC_DIR, 'styles.css'), 'utf8');
const indexHtml = readFileSync(resolve(WEB_DIR, 'index.html'), 'utf8');

function extractRuleBlock(css: string, selector: string): string {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const matches = Array.from(
    css.matchAll(new RegExp(`(?:^|\\n)${escaped}\\s*\\{([^}]*)\\}`, 'g')),
  );
  expect(matches.length, `Expected CSS rule block for "${selector}"`).toBeGreaterThan(0);
  return matches.map((m) => m[1]).join('\n');
}

describe('dark-room CSS & CSP-safe favicon regression', () => {
  it('defines all required 3D viewport, FilterBar, and PacketTable selectors', () => {
    const requiredSelectors = [
      '.viz3d-viewport',
      '.viz3d-stage-host',
      '.viz3d-canvas',
      '.viz3d-controls-bar',
      '.viz3d-control-group',
      '.viz3d-btn',
      '.viz3d-speed-select',
      '.viz3d-scrub-input',
      '.viz3d-scrub-readout',
      '.viz3d-hover-hud',
      '.viz3d-fallback',
      '.inspector-filter-bar',
      '.filter-bar-form',
      '.filter-input',
      '.filter-status',
      '.filter-clear-button',
      '.filter-error',
      '.filter-chips',
      '.filter-chip',
      '.inspector-packet-table',
      '.packet-table-header',
      '.packet-table-header-cell',
      '.packet-row',
      '.packet-cell',
      '.proto-badge',
      '.asn-badge',
      '.pqc-badge',
      '.pqc-badge--pqc',
      '.pqc-badge--hybrid',
      '.pqc-badge--classical',
      '.pqc-badge--legacy',
      '.pqc-badge--unknown',
    ];

    for (const selector of requiredSelectors) {
      expect(stylesCss, `Missing CSS selector ${selector}`).toContain(selector);
    }
  });

  it('sizes .viz3d-canvas with width: 100%, min-height: 360px, and display: block', () => {
    const canvasBlock = extractRuleBlock(stylesCss, '.viz3d-canvas');
    expect(canvasBlock).toMatch(/width\s*:\s*100%\s*;/);
    expect(canvasBlock).toMatch(/min-height\s*:\s*360px\s*;/);
    expect(canvasBlock).toMatch(/display\s*:\s*block\s*;/);
  });

  it('applies a shared 9-column CSS grid to .packet-table-header and .packet-row', () => {
    const sharedGridMatch = stylesCss.match(
      /\.packet-table-header\s*,\s*\.packet-row\s*\{([^}]*)\}/m,
    );
    expect(
      sharedGridMatch,
      'Expected shared .packet-table-header, .packet-row CSS grid rule',
    ).not.toBeNull();

    const gridBlock = sharedGridMatch?.[1] ?? '';
    expect(gridBlock).toMatch(/display\s*:\s*grid\s*;/);

    const colsMatch = gridBlock.match(/grid-template-columns\s*:\s*([^;]+);/);
    const colsValue = colsMatch?.[1] ?? '';
    expect(colsValue.length).toBeGreaterThan(0);

    // Count top-level whitespace-separated column track definitions (ignoring spaces inside minmax(...)).
    const tracks = colsValue
      .trim()
      .replace(/minmax\([^)]+\)/g, 'MINMAX')
      .split(/\s+/);
    expect(tracks).toHaveLength(9);

    // Preserve virtualized row height & transform positioning set inline by PacketTable.ts.
    const rowBlock = extractRuleBlock(stylesCss, '.packet-row');
    expect(rowBlock).toMatch(/box-sizing\s*:\s*border-box\s*;/);
    expect(rowBlock).not.toMatch(/(?:^|;)\s*height\s*:/);
    expect(rowBlock).not.toMatch(/(?:^|;)\s*transform\s*:/);
  });

  it('includes a CSP-safe data:image/svg+xml favicon without weakening CSP', () => {
    expect(indexHtml).toMatch(
      /<link[^>]*rel=["']icon["'][^>]*type=["']image\/svg\+xml["'][^>]*href=["']data:image\/svg\+xml,/is,
    );
    expect(indexHtml).toContain(
      "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; connect-src 'self'; img-src 'self' data:; style-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'",
    );
    expect(indexHtml).not.toMatch(/<style[\s>]/i);
    expect(indexHtml).toMatch(/<script\s+type=["']module["']\s+src=["']\/src\/main\.ts["']><\/script>/i);
  });
});
