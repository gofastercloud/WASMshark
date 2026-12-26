import { existsSync, readFileSync } from 'node:fs';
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

  it('sets touch-action: none on .viz3d-canvas to prevent mobile scroll conflict', () => {
    const canvasBlock = extractRuleBlock(stylesCss, '.viz3d-canvas');
    expect(canvasBlock).toMatch(/touch-action\s*:\s*none\s*;/);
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

  it('synchronises PacketTable horizontal scroll via .inspector-packet-table and .packet-table-inner', () => {
    const tableBlock = extractRuleBlock(stylesCss, '.inspector-packet-table');
    expect(tableBlock).toMatch(/min-width\s*:\s*0\s*;/);
    expect(tableBlock).toMatch(/overflow-x\s*:\s*auto\s*;/);
    expect(tableBlock).toMatch(/overflow-y\s*:\s*hidden\s*;/);

    const innerBlock = extractRuleBlock(stylesCss, '.packet-table-inner');
    expect(innerBlock).toMatch(/width\s*:\s*100%\s*;/);
    expect(innerBlock).toMatch(/min-width\s*:\s*1094px\s*;/);
    expect(innerBlock).toMatch(/display\s*:\s*flex\s*;/);
    expect(innerBlock).toMatch(/flex-direction\s*:\s*column\s*;/);

    const viewportBlock = extractRuleBlock(stylesCss, '.packet-table-viewport');
    expect(viewportBlock).toMatch(/overflow-y\s*:\s*auto\s*;/);
    expect(viewportBlock).toMatch(/overflow-x\s*:\s*hidden\s*;/);
  });

  it('defines responsive .workspace-detail-grid breakpoints and min-width: 0 containment', () => {
    const gridBlock = extractRuleBlock(stylesCss, '.workspace-detail-grid');
    expect(gridBlock).toMatch(/grid-template-columns\s*:\s*minmax\(0,\s*1fr\)\s*;/);

    const childBlock = extractRuleBlock(stylesCss, '.workspace-detail-grid > *');
    expect(childBlock).toMatch(/min-width\s*:\s*0\s*;/);

    const bp900 = stylesCss.match(
      /@media\s*\(min-width:\s*900px\)\s*\{([\s\S]*?\}\s*)\}/,
    );
    expect(bp900, 'Expected @media (min-width: 900px) block').not.toBeNull();
    expect(bp900?.[1]).toMatch(
      /\.workspace-detail-grid\s*\{[^}]*grid-template-columns\s*:\s*repeat\(2,\s*minmax\(0,\s*1fr\)\)\s*;/,
    );

    const bp1400 = stylesCss.match(
      /@media\s*\(min-width:\s*1400px\)\s*\{([\s\S]*?\}\s*)\}/,
    );
    expect(bp1400, 'Expected @media (min-width: 1400px) block').not.toBeNull();
    expect(bp1400?.[1]).toMatch(
      /\.workspace-detail-grid\s*\{[^}]*grid-template-columns\s*:\s*repeat\(4,\s*minmax\(0,\s*1fr\)\)\s*;/,
    );
  });

  it('contains DissectionTree and HexViewer overflow without clipping', () => {
    const treeBlock = extractRuleBlock(stylesCss, '.inspector-dissection-tree');
    expect(treeBlock).toMatch(/min-width\s*:\s*0\s*;/);
    expect(treeBlock).toMatch(/overflow-x\s*:\s*auto\s*;/);

    const hexBlock = extractRuleBlock(stylesCss, '.inspector-hex-viewer');
    expect(hexBlock).toMatch(/min-width\s*:\s*0\s*;/);
    expect(hexBlock).toMatch(/overflow-x\s*:\s*auto\s*;/);

    const hexRowBlock = extractRuleBlock(stylesCss, '.hex-row');
    expect(hexRowBlock).toMatch(/white-space\s*:\s*nowrap\s*;/);
    expect(hexRowBlock).toMatch(/width\s*:\s*max-content\s*;/);
    expect(hexRowBlock).toMatch(/min-width\s*:\s*100%\s*;/);

    for (const colSelector of ['.hex-offset', '.hex-bytes', '.hex-ascii']) {
      expect(stylesCss).toContain(colSelector);
    }
    expect(stylesCss).toContain('.hex-viewer-viewport');
  });

  it('includes CSP-safe PNG favicon and apple-touch-icon without weakening CSP', () => {
    expect(indexHtml).toMatch(
      /<link[^>]*rel=["']icon["'][^>]*type=["']image\/png["'][^>]*href=["']\/wasmshark-logo\.png["'][^>]*\/?>/is,
    );
    expect(indexHtml).toMatch(
      /<link[^>]*rel=["']apple-touch-icon["'][^>]*href=["']\/wasmshark-logo\.png["'][^>]*\/?>/is,
    );
    expect(existsSync(resolve(WEB_DIR, 'public/wasmshark-logo.png'))).toBe(true);
    expect(indexHtml).toContain(
      "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self' blob:; connect-src 'self' https://huggingface.co https://*.hf.co https://cas-bridge.xethub.hf.co; img-src 'self' data:; style-src 'self'; object-src 'none'; base-uri 'none'; form-action 'none'",
    );
    expect(indexHtml).not.toMatch(/<style[\s>]/i);
    expect(indexHtml).toMatch(/<script\s+type=["']module["']\s+src=["']\/src\/main\.ts["']><\/script>/i);
  });

  it('styles .workspace-brand as a horizontal flex row and .app-logo with fixed 36x36 dimensions', () => {
    const brandBlock = extractRuleBlock(stylesCss, '.workspace-brand');
    expect(brandBlock).toMatch(/display\s*:\s*flex\s*;/);
    expect(brandBlock).toMatch(/align-items\s*:\s*center\s*;/);
    expect(brandBlock).toMatch(/gap\s*:/);

    const logoBlock = extractRuleBlock(stylesCss, '.app-logo');
    expect(logoBlock).toMatch(/display\s*:\s*block\s*;/);
    expect(logoBlock).toMatch(/width\s*:\s*36px\s*;/);
    expect(logoBlock).toMatch(/height\s*:\s*36px\s*;/);
    expect(logoBlock).toMatch(/flex-shrink\s*:\s*0\s*;/);
  });

  it('defines dark-room protocol badges, DissectionTree, HexViewer, and SessionStream rules', () => {
    const requiredRules = [
      '.proto-badge--tls',
      '.proto-badge--http',
      '.proto-badge--dns',
      '.proto-badge--tcp',
      '.proto-badge--udp',
      '.proto-badge--quic',
      '.proto-badge--icmp',
      '.proto-badge--arp',
      '.dissection-node--selected',
      '.dissection-layer-badge',
      '.dissection-label',
      '.dissection-value',
      '.dissection-range',
      '.hex-byte.is-highlighted',
      '.ascii-char.is-highlighted',
      '.hex-ruler',
      '.hex-byte--zero',
      '.hex-byte--printable',
      '.hex-byte--control',
      '.stream-turn--c2s .stream-turn-dir',
      '.stream-turn--s2c .stream-turn-dir',
    ];

    for (const selector of requiredRules) {
      expect(stylesCss, `Missing CSS rule for ${selector}`).toContain(selector);
      const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      expect(
        stylesCss,
        `Expected non-empty CSS block for ${selector}`,
      ).toMatch(new RegExp(`${escaped}[^{]*\\{[^}]+\\}`, 'm'));
    }
  });
});
