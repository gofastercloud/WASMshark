import { EventEmitter } from 'node:events';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { describe, expect, it, vi } from 'vitest';
import { selfHostOnnxRuntimeAssetsPlugin } from '../../../vite.config.ts';
import {
  createLocalAiWorkerHandler,
  formatLocalAiError,
  resolveOnnxWasmBaseUrl,
  type LocalAiWorkerResponse,
  type TransformersModuleLike,
} from './index.ts';

function makeMockTransformersEnv() {
  const wasm: {
    wasmPaths?: string | Record<string, string>;
    numThreads?: number;
    proxy?: boolean;
  } = {};
  const env: NonNullable<TransformersModuleLike['env']> = {
    backends: {
      onnx: {
        wasm,
      },
    },
  };
  return { env, wasm };
}

describe('ONNX Runtime Web self-hosted WASM paths and diagnostics', () => {
  it('resolves same-origin /onnx/ URLs for http(s) workers and falls back to /onnx/ in non-browser contexts', () => {
    expect(
      resolveOnnxWasmBaseUrl('https://wasmshark.local/assets/worker-123.js'),
    ).toBe('https://wasmshark.local/onnx/');
    expect(resolveOnnxWasmBaseUrl('http://localhost:5173/src/ai/worker.ts')).toBe(
      'http://localhost:5173/onnx/',
    );
    expect(resolveOnnxWasmBaseUrl(undefined)).toBe('/onnx/');
    expect(resolveOnnxWasmBaseUrl('file:///Users/test/worker.js')).toBe('/onnx/');
    expect(resolveOnnxWasmBaseUrl('not-a-valid-url')).toBe('/onnx/');
  });

  it('configures wasmPaths before pipeline() and forces numThreads=1 and proxy=false even when crossOriginIsolated is true', async () => {
    const { env, wasm } = makeMockTransformersEnv();
    let observedWasmPathsAtPipelineCall: unknown;
    let observedNumThreadsAtPipelineCall: unknown;
    let observedProxyAtPipelineCall: unknown;

    const responses: LocalAiWorkerResponse[] = [];
    const handler = createLocalAiWorkerHandler(
      (res) => responses.push(res),
      {
        getNavigator: () => undefined,
        isWasmSupported: () => true,
        getLocationHref: () => 'https://app.example.com/assets/worker.js',
        isCrossOriginIsolated: () => false,
        loadTransformers: async () => ({
          env,
          pipeline: async () => {
            observedWasmPathsAtPipelineCall = wasm.wasmPaths;
            observedNumThreadsAtPipelineCall = wasm.numThreads;
            observedProxyAtPipelineCall = wasm.proxy;
            return async () => [{ generated_text: '{}' }];
          },
        }),
      },
    );

    await handler({ data: { type: 'init', requestId: 'req-non-coi' } });

    expect(observedWasmPathsAtPipelineCall).toBe('https://app.example.com/onnx/');
    expect(String(observedWasmPathsAtPipelineCall)).not.toContain('jsdelivr.net');
    expect(observedNumThreadsAtPipelineCall).toBe(1);
    expect(observedProxyAtPipelineCall).toBe(false);

    // Even when crossOriginIsolated === true, numThreads=1 and proxy=false are forced
    // to prevent nested ONNX pthread workers and iOS Safari JetSam OOM kills.
    const isolatedEnv: NonNullable<TransformersModuleLike['env']> = {};
    const isolatedHandler = createLocalAiWorkerHandler(() => {}, {
      getNavigator: () => undefined,
      isWasmSupported: () => true,
      getLocationHref: () => undefined,
      isCrossOriginIsolated: () => true,
      loadTransformers: async () => ({
        env: isolatedEnv,
        pipeline: async () => async () => [{ generated_text: '{}' }],
      }),
    });

    await isolatedHandler({ data: { type: 'init', requestId: 'req-coi' } });

    expect(isolatedEnv.backends?.onnx?.wasm?.wasmPaths).toBe('/onnx/');
    expect(isolatedEnv.backends?.onnx?.wasm?.numThreads).toBe(1);
    expect(isolatedEnv.backends?.onnx?.wasm?.proxy).toBe(false);
  });

  it('falls back cleanly to WASM on ERR: [webgpu] TypeError: Load failed and preserves diagnostic.detail', async () => {
    const { env } = makeMockTransformersEnv();
    const responses: LocalAiWorkerResponse[] = [];
    const pipelineSpy = vi.fn(
      async (
        _task: 'text-generation',
        _model: string,
        options?: { device?: 'webgpu' | 'wasm' },
      ) => {
        if (options?.device === 'webgpu') {
          throw new Error(
            'no available backend found. ERR: [webgpu] TypeError: Load failed',
          );
        }
        return async () => [{ generated_text: '{}' }];
      },
    );

    const handler = createLocalAiWorkerHandler(
      (res) => responses.push(res),
      {
        getNavigator: () => ({
          gpu: {
            requestAdapter: async () => ({
              name: 'mock-adapter',
              features: new Set(['shader-f16']),
              requestDevice: async () => ({ destroy: () => {} }),
            }),
          },
        }),
        isWasmSupported: () => true,
        getLocationHref: () => 'http://localhost:5173/worker.js',
        isCrossOriginIsolated: () => false,
        loadTransformers: async () => ({
          env,
          pipeline: pipelineSpy,
        }),
      },
    );

    await handler({ data: { type: 'init', requestId: 'req-fallback' } });

    expect(pipelineSpy).toHaveBeenCalledTimes(1);
    const initResult = responses.find((r) => r.type === 'init_result');
    expect(initResult).toMatchObject({
      type: 'init_result',
      requestId: 'req-fallback',
      ok: false,
      fallbackToWasm: true,
      diagnostic: {
        code: 'webgpu-init-failed-fallback-wasm',
        severity: 'warning',
        detail:
          'no available backend found. ERR: [webgpu] TypeError: Load failed',
      },
    });
  });

  it('classifies ONNX backend init errors as onnx-backend-init-failed separately from Hugging Face network-fetch-failed', () => {
    const onnxErr = formatLocalAiError(
      new Error('no available backend found. ERR: [webgpu] TypeError: Load failed'),
    );
    expect(onnxErr.diagnostic.code).toBe('onnx-backend-init-failed');
    expect(onnxErr.diagnostic.detail).toContain('ERR: [webgpu]');
    expect(onnxErr.message).not.toContain('huggingface.co');

    const wasmBackendErr = formatLocalAiError(
      new Error('ERR: [wasm] failed to instantiate ort-wasm-simd-threaded.jsep.wasm'),
    );
    expect(wasmBackendErr.diagnostic.code).toBe('onnx-backend-init-failed');

    const hfFetchErr = formatLocalAiError(
      new Error('TypeError: Failed to fetch https://huggingface.co/model.onnx'),
    );
    expect(hfFetchErr.diagnostic.code).toBe('network-fetch-failed');
    expect(hfFetchErr.message).toContain('huggingface.co');
  });

  it('decodes numeric Emscripten WASM abort codes, RangeError, and OOM errors into onnx-backend-init-failed', () => {
    for (const input of [
      576720528,
      '576720528',
      new RangeError('WebAssembly.Memory(): could not allocate memory'),
      new Error('Cannot enlarge memory arrays to size 268435456 bytes (OOM)'),
      new Error('std::bad_alloc during allocation failed: memory access out of bounds'),
    ]) {
      const formatted = formatLocalAiError(input);
      expect(formatted.diagnostic.code).toBe('onnx-backend-init-failed');
      expect(formatted.diagnostic.severity).toBe('error');
      expect(formatted.diagnostic.detail).toBe(
        input instanceof Error ? input.message : String(input),
      );
      expect(formatted.message).toContain('out of memory or aborted');
      expect(formatted.message).toContain('heuristics');
      expect(formatted.message).toContain(
        `(${input instanceof Error ? input.message : String(input)})`,
      );
    }
  });

  it('serves only allowlisted ONNX JSEP assets with accurate Content-Type headers and rejects traversal', () => {
    const plugin = selfHostOnnxRuntimeAssetsPlugin();
    let registeredMiddleware:
      | ((req: IncomingMessage, res: ServerResponse, next: () => void) => void)
      | undefined;

    const mockServer = {
      middlewares: {
        use(
          fn: (
            req: IncomingMessage,
            res: ServerResponse,
            next: () => void,
          ) => void,
        ) {
          registeredMiddleware = fn;
        },
      },
    };

    const configureServer = plugin.configureServer as
      | ((server: typeof mockServer) => void)
      | undefined;
    configureServer?.(mockServer);
    expect(registeredMiddleware).toBeTypeOf('function');

    const invokeMiddleware = (url: string, method = 'GET') => {
      const headers = new Map<string, string>();
      let body: Buffer | string | undefined;
      let nextCalled = false;
      const res = {
        statusCode: 200,
        setHeader(name: string, value: string) {
          headers.set(name.toLowerCase(), value);
        },
        end(chunk?: Buffer | string) {
          body = chunk;
        },
      } as unknown as ServerResponse;
      const req = Object.assign(new EventEmitter(), {
        url,
        method,
      }) as unknown as IncomingMessage;

      registeredMiddleware!(req, res, () => {
        nextCalled = true;
      });
      return { statusCode: res.statusCode, headers, body, nextCalled };
    };

    const mjsRes = invokeMiddleware('/onnx/ort-wasm-simd-threaded.jsep.mjs');
    expect(mjsRes.statusCode).toBe(200);
    expect(mjsRes.headers.get('content-type')).toBe(
      'text/javascript; charset=utf-8',
    );
    expect(Buffer.isBuffer(mjsRes.body)).toBe(true);
    expect((mjsRes.body as Buffer).byteLength).toBeGreaterThan(0);

    const wasmRes = invokeMiddleware('/onnx/ort-wasm-simd-threaded.jsep.wasm');
    expect(wasmRes.statusCode).toBe(200);
    expect(wasmRes.headers.get('content-type')).toBe('application/wasm');
    expect(Buffer.isBuffer(wasmRes.body)).toBe(true);
    expect((wasmRes.body as Buffer).byteLength).toBeGreaterThan(0);

    const traversalRes = invokeMiddleware('/onnx/../package.json');
    expect(traversalRes.statusCode).toBe(404);
    expect(traversalRes.nextCalled).toBe(false);

    const nonOnnxRes = invokeMiddleware('/assets/main.js');
    expect(nonOnnxRes.nextCalled).toBe(true);
  });
});
