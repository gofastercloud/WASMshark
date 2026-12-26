import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import viteConfig, { CSP_POLICY, LOCAL_AI_ALLOWED_ORIGINS } from '../vite.config.ts';

const SRC_DIR = dirname(fileURLToPath(import.meta.url));
const WEB_DIR = resolve(SRC_DIR, '..');
const indexHtml = readFileSync(resolve(WEB_DIR, 'index.html'), 'utf8');

function extractMetaCsp(html: string): string {
  const match = html.match(
    /<meta\b[^>]*http-equiv=["']Content-Security-Policy["'][^>]*content=(?:"([^"]+)"|'([^']+)')[^>]*\/?>/i,
  );
  expect(match, 'Expected <meta http-equiv="Content-Security-Policy"> in web/index.html').not.toBeNull();
  return match?.[1] ?? match?.[2] ?? '';
}

function parseCspDirectives(policy: string): Map<string, string[]> {
  const directives = new Map<string, string[]>();
  for (const rawDirective of policy.split(';')) {
    const trimmed = rawDirective.trim();
    if (!trimmed) continue;
    const [name, ...sources] = trimmed.split(/\s+/);
    if (name) {
      directives.set(name, sources);
    }
  }
  return directives;
}

describe('Content-Security-Policy configuration', () => {
  it('keeps web/vite.config.ts and web/index.html CSP policies verbatim in sync', () => {
    const metaCsp = extractMetaCsp(indexHtml);
    expect(metaCsp).toBe(CSP_POLICY);
    expect(viteConfig.server?.headers?.['Content-Security-Policy']).toBe(CSP_POLICY);
    expect(viteConfig.preview?.headers?.['Content-Security-Policy']).toBe(CSP_POLICY);
  });

  it('allows only self and explicit Hugging Face origins in connect-src', () => {
    const directives = parseCspDirectives(CSP_POLICY);
    const expectedOrigins = [
      'https://huggingface.co',
      'https://*.hf.co',
      'https://cas-bridge.xethub.hf.co',
    ];

    expect([...LOCAL_AI_ALLOWED_ORIGINS]).toEqual(expectedOrigins);
    expect(directives.get('connect-src')).toEqual(["'self'", ...expectedOrigins]);
    expect(directives.get('connect-src')).not.toContain('*');
    expect(directives.get('connect-src')).not.toContain('https:');
    expect(directives.get('connect-src')).not.toContain('http:');
    expect(directives.get('connect-src')).not.toContain('https://example.com');
  });

  it('allows self and blob workers in worker-src for ONNX WASM threads', () => {
    const directives = parseCspDirectives(CSP_POLICY);
    expect(directives.get('worker-src')).toEqual(["'self'", 'blob:']);
  });

  it('preserves all strict directives and rejects unsafe directives or wildcards', () => {
    const directives = parseCspDirectives(CSP_POLICY);

    expect(directives.get('default-src')).toEqual(["'self'"]);
    expect(directives.get('script-src')).toEqual(["'self'", "'wasm-unsafe-eval'"]);
    expect(directives.get('img-src')).toEqual(["'self'", 'data:']);
    expect(directives.get('style-src')).toEqual(["'self'"]);
    expect(directives.get('object-src')).toEqual(["'none'"]);
    expect(directives.get('base-uri')).toEqual(["'none'"]);
    expect(directives.get('form-action')).toEqual(["'none'"]);

    for (const [directive, sources] of directives) {
      expect(sources, `${directive} must not use 'unsafe-inline'`).not.toContain("'unsafe-inline'");
      expect(sources, `${directive} must not use 'unsafe-eval'`).not.toContain("'unsafe-eval'");
      expect(sources, `${directive} must not use wildcard *`).not.toContain('*');
      expect(sources, `${directive} must not use scheme wildcard https:`).not.toContain('https:');
      expect(sources, `${directive} must not use scheme wildcard http:`).not.toContain('http:');
    }
  });
});
