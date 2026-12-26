import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Plugin } from 'vite';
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

const ONNX_ROUTE_PREFIX = '/onnx/';

const ONNX_ASSET_CONTENT_TYPES: ReadonlyMap<string, string> = new Map([
  ['ort-wasm-simd-threaded.jsep.mjs', 'text/javascript; charset=utf-8'],
  ['ort-wasm-simd-threaded.jsep.wasm', 'application/wasm'],
]);

function resolveOnnxDistDir(): string {
  return resolve(
    dirname(fileURLToPath(import.meta.url)),
    'node_modules/@huggingface/transformers/dist',
  );
}

function createOnnxAssetMiddleware(onnxDistDir: string) {
  return (
    req: IncomingMessage,
    res: ServerResponse,
    next: () => void,
  ): void => {
    const rawUrl = req.url ?? '';
    const pathname = rawUrl.split('?', 1)[0] ?? '';
    if (!pathname.startsWith(ONNX_ROUTE_PREFIX)) {
      next();
      return;
    }

    const filename = pathname.slice(ONNX_ROUTE_PREFIX.length);
    const contentType = ONNX_ASSET_CONTENT_TYPES.get(filename);
    if (!contentType) {
      res.statusCode = 404;
      res.end('Not found');
      return;
    }

    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.statusCode = 405;
      res.end('Method not allowed');
      return;
    }

    try {
      const data = readFileSync(resolve(onnxDistDir, filename));
      res.statusCode = 200;
      res.setHeader('Content-Type', contentType);
      res.setHeader('Content-Length', String(data.byteLength));
      res.end(req.method === 'HEAD' ? undefined : data);
    } catch {
      res.statusCode = 404;
      res.end('Not found');
    }
  };
}

/**
 * Serves and emits the allowlisted ONNX Runtime Web JSEP assets from
 * `node_modules/@huggingface/transformers/dist/` at `/onnx/` so workers
 * never fall back to blocked third-party CDNs under strict CSP.
 */
export function selfHostOnnxRuntimeAssetsPlugin(): Plugin {
  const onnxDistDir = resolveOnnxDistDir();
  const middleware = createOnnxAssetMiddleware(onnxDistDir);

  return {
    name: 'self-host-onnx-runtime-assets',
    configureServer(server) {
      server.middlewares.use(middleware);
    },
    configurePreviewServer(server) {
      server.middlewares.use(middleware);
    },
    generateBundle() {
      for (const filename of ONNX_ASSET_CONTENT_TYPES.keys()) {
        const source = readFileSync(resolve(onnxDistDir, filename));
        this.emitFile({
          type: 'asset',
          fileName: `onnx/${filename}`,
          source,
        });
      }
    },
  };
}

export default defineConfig({
  plugins: [selfHostOnnxRuntimeAssetsPlugin()],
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
