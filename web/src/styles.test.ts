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

  it('declares @layer ordering and forbids !important outside [hidden]', () => {
    const layerOrderMatch = stylesCss.match(
      /^\s*@layer\s+tokens\s*,\s*base\s*,\s*layout\s*,\s*components\s*,\s*utilities\s*;/m,
    );
    expect(layerOrderMatch, 'Expected @layer tokens, base, layout, components, utilities;').not.toBeNull();

    const orderIdx = stylesCss.indexOf(layerOrderMatch![0]);
    const tokenIdx = stylesCss.indexOf('@layer tokens {');
    const baseIdx = stylesCss.indexOf('@layer base {');
    const layoutIdx = stylesCss.indexOf('@layer layout {');
    const componentsIdx = stylesCss.indexOf('@layer components {');
    const utilitiesIdx = stylesCss.indexOf('@layer utilities {');

    expect(orderIdx).toBeLessThan(tokenIdx);
    expect(tokenIdx).toBeLessThan(baseIdx);
    expect(baseIdx).toBeLessThan(layoutIdx);
    expect(layoutIdx).toBeLessThan(componentsIdx);
    expect(componentsIdx).toBeLessThan(utilitiesIdx);

    const importantMatches = stylesCss.match(/!important/g) ?? [];
    expect(importantMatches).toHaveLength(1);
    expect(stylesCss).toMatch(/\[hidden\]\s*\{\s*display:\s*none\s*!important;\s*\}/);
  });

  it('uses Blood-Sonar Obsidian OKLCH tokens and color-mix(in oklab, ...) without legacy hex or color-mix(in oklch, ...)', () => {
    expect(stylesCss).toContain('--bg-abyssal: oklch(');
    expect(stylesCss).toContain('--accent-crimson: oklch(');
    expect(stylesCss).toContain('--accent-cyan: oklch(');
    expect(stylesCss).toContain('--accent-emerald: oklch(');

    for (const legacyHex of ['#0f172a', '#1e293b', '#273549', '#334155', '#38bdf8', '#f8fafc', '#94a3b8']) {
      expect(stylesCss.toLowerCase()).not.toContain(legacyHex);
    }

    expect(stylesCss).toMatch(/color-mix\(\s*in\s+oklab\s*,/);
    expect(stylesCss).not.toMatch(/color-mix\(\s*in\s+oklch\b/i);
    expect(existsSync(resolve(WEB_DIR, 'DESIGN_SYSTEM.md'))).toBe(true);
  });

  it('includes pure-CSS radial-gradient texture, fluid clamp() typography, cockpit header, popover/dialog, and mobile touch targets', () => {
    expect(stylesCss).toContain('radial-gradient(');
    expect(stylesCss).toContain('clamp(');
    expect(stylesCss).toContain('font-variant-numeric: tabular-nums');

    expect(stylesCss).toMatch(/\.cockpit-header[\s\S]*?position:\s*sticky;/);
    expect(stylesCss).toMatch(/max-height:\s*64px;/);
    expect(stylesCss).toContain('.telemetry-pills');
    expect(stylesCss).toContain('.telemetry-pill');
    expect(stylesCss).toContain('[popover]');
    expect(stylesCss).toContain('dialog.shortcuts-dialog');
    expect(stylesCss).toContain('@starting-style');
    expect(stylesCss).toContain('transition-behavior: allow-discrete');
    expect(stylesCss).toContain('.intake-hero');
    expect(stylesCss).toContain('translateY(-2px)');
    expect(stylesCss).toMatch(/min-height:\s*44px;/);
    expect(stylesCss).toMatch(/@layer utilities\s*\{[\s\S]*@media\s*\(max-width:\s*600px\)\s*\{[\s\S]*\.file-picker-label[\s\S]*min-height:\s*44px;/);
  });

  it('gates micro-interactions inside @media (prefers-reduced-motion: no-preference) and defines forced-colors overrides', () => {
    const reducedMotionMatch = stylesCss.match(
      /@media\s*\(prefers-reduced-motion:\s*no-preference\)\s*\{([\s\S]*?)\n\}\s*(?:\/\*[\s\S]*?\*\/\s*)*@media\s*\(forced-colors:\s*active\)/,
    );
    expect(reducedMotionMatch, 'Expected @media (prefers-reduced-motion: no-preference) block').not.toBeNull();
    const motionBlock = reducedMotionMatch?.[1] ?? '';

    expect(motionBlock).toContain('scale(0.98)');
    expect(motionBlock).toContain('translateY(-2px)');
    expect(motionBlock).toContain('@keyframes sonar-shimmer');
    expect(motionBlock).toContain('::view-transition-');
    expect(motionBlock).toContain('@starting-style');

    const forcedColorsMatch = stylesCss.match(
      /@media\s*\(forced-colors:\s*active\)\s*\{([\s\S]*)\n\}\s*\n\}/,
    );
    expect(forcedColorsMatch, 'Expected @media (forced-colors: active) block').not.toBeNull();
    const forcedBlock = forcedColorsMatch?.[1] ?? '';

    for (const sysColor of ['Canvas', 'CanvasText', 'Highlight', 'HighlightText', 'ButtonFace', 'ButtonText']) {
      expect(forcedBlock).toContain(sysColor);
    }
  });

  it('stacks .cockpit-header at z-index: 30, wraps into 2 rows at <=1080px, and isolates .viz3d-stage-host', () => {
    const extractBraceBlock = (source: string, headerRe: RegExp): string => {
      const match = source.match(headerRe);
      expect(match, `Expected block matching ${headerRe}`).not.toBeNull();
      const startIdx = (match?.index ?? 0) + (match?.[0].length ?? 0);
      let depth = 1;
      let idx = startIdx;
      while (idx < source.length && depth > 0) {
        if (source[idx] === '{') depth++;
        else if (source[idx] === '}') depth--;
        idx++;
      }
      expect(depth, `Unclosed brace block for ${headerRe}`).toBe(0);
      return source.slice(startIdx, idx - 1);
    };

    const layoutLayer = extractBraceBlock(stylesCss, /@layer layout\s*\{/);
    const componentsLayer = extractBraceBlock(stylesCss, /@layer components\s*\{/);

    const headerMatch = layoutLayer.match(
      /\.app-header\s*,\s*\.workspace-header\s*,\s*\.cockpit-header\s*\{([^}]*)\}/,
    );
    expect(headerMatch, 'Expected .app-header, .workspace-header, .cockpit-header rule').not.toBeNull();
    const headerBlock = headerMatch?.[1] ?? '';
    expect(headerBlock).toMatch(/z-index\s*:\s*30\s*;/);
    expect(headerBlock).toMatch(
      /background\s*:\s*color-mix\(\s*in\s+oklab\s*,\s*var\(--surface-glass\)\s+94%\s*,\s*var\(--bg-abyssal\)\s*\)\s*;/,
    );
    expect(headerBlock).toMatch(/flex-wrap\s*:\s*nowrap\s*;/);
    expect(headerBlock).toMatch(/max-height\s*:\s*64px\s*;/);

    const layout1080Block = extractBraceBlock(layoutLayer, /@media\s*\(max-width:\s*1080px\)\s*\{/);
    expect(layout1080Block).toMatch(/max-height\s*:\s*none\s*;/);
    expect(layout1080Block).toMatch(/flex-wrap\s*:\s*wrap\s*;/);
    expect(layout1080Block).toMatch(/\.workspace-brand\s*\{[^}]*flex\s*:\s*1\s+1\s+auto\s*;/);

    const layout600Block = extractBraceBlock(layoutLayer, /@media\s*\(max-width:\s*600px\)\s*\{/);
    expect(layout600Block).not.toMatch(/flex-wrap\s*:\s*nowrap\s*;/);

    const comp1080Block = extractBraceBlock(componentsLayer, /@media\s*\(max-width:\s*1080px\)\s*\{/);
    expect(comp1080Block).toMatch(
      /\.telemetry-pills\s*\{[^}]*order\s*:\s*3\s*;[^}]*flex\s*:\s*1\s+1\s+100%\s*;[^}]*overflow-x\s*:\s*auto\s*;/s,
    );
    expect(comp1080Block).toMatch(
      /\.telemetry-pill\s*\{[^}]*min-width\s*:\s*0\s*;[^}]*overflow\s*:\s*hidden\s*;[^}]*text-overflow\s*:\s*ellipsis\s*;[^}]*white-space\s*:\s*nowrap\s*;/s,
    );

    const comp540Block = extractBraceBlock(componentsLayer, /@media\s*\(max-width:\s*540px\)\s*\{/);
    expect(comp540Block).toMatch(/\.cockpit-actions\s*\{[^}]*flex-wrap\s*:\s*wrap\s*;/);
    expect(comp540Block).toMatch(/\.cockpit-action-btn\s*\{[^}]*padding\s*:/);

    const stageHostBlock = extractRuleBlock(stylesCss, '.viz3d-stage-host');
    expect(stageHostBlock).toMatch(/isolation\s*:\s*isolate\s*;/);
    expect(stageHostBlock).toMatch(/z-index\s*:\s*0\s*;/);
  });
});
