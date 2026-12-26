import { defineConfig } from 'vitest/config';

// These explicit Hugging Face origins and `blob:` worker support are required
// solely for opt-in `@huggingface/transformers` model weight downloads and ONNX
// WASM worker threads.
export const LOCAL_AI_ALLOWED_ORIGINS = [
  'https://huggingface.co',
  'https://*.hf.co',
  'https://cas-bridge.xethub.hf.co',
] as const;

export const CSP_POLICY = [
  "default-src 'self'",
  "script-src 'self' 'wasm-unsafe-eval'",
  "worker-src 'self' blob:",
  `connect-src 'self' ${LOCAL_AI_ALLOWED_ORIGINS.join(' ')}`,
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
