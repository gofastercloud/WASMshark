import { defineConfig } from 'vitest/config';

const CSP_POLICY = [
  "default-src 'self'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "worker-src 'self'",
  "connect-src 'self'",
  "img-src 'self' data:",
  "style-src 'self'",
  "object-src 'none'",
  "base-uri 'none'",
  "form-action 'none'",
].join('; ');

export default defineConfig({
  worker: {
    format: 'es',
  },
  server: {
    headers: {
      'Content-Security-Policy': CSP_POLICY,
    },
  },
  preview: {
    headers: {
      'Content-Security-Policy': CSP_POLICY,
    },
  },
  test: {
    environment: 'node',
    include: ['src/**/*.test.ts'],
  },
});
