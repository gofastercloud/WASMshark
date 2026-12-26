import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  buildSessionSummary,
  classifySessionHeuristic,
  type SessionSummary,
} from '../classifier/index.ts';
import {
  clearModelCache,
  createLocalAiWorkerHandler,
  detectWebGpuCapabilities,
  detectWebGpuSupport,
  getModelCacheStatus,
  LOCAL_AI_MODEL_ID,
  LOCAL_AI_MODEL_MANIFEST,
  LOCAL_AI_STATES,
  LocalAiClient,
  parseModelInsightResponse,
  shouldPreferWasmBackend,
  type CacheStorageLike,
  type LocalAiState,
  type LocalAiWorkerLike,
  type LocalAiWorkerRequest,
  type LocalAiWorkerResponse,
  type TransformersModuleLike,
} from './index.ts';

function makeSampleSummary(
  overrides: Partial<SessionSummary> = {},
): SessionSummary {
  return {
    ...buildSessionSummary({
      sessionId: 'sess-rt-1',
      protocol: 'tls',
      srcPort: 54321,
      dstPort: 443,
      tls: {
        version: 'TLS 1.3',
        posture: 'hybrid',
        pqcKeyExchange: 'X25519MLKEM768',
        sni: 'api.example.com',
        alpn: 'h2',
      },
      packetCount: 12,
      byteCount: 2048,
      hasRetransmit: false,
      hasReset: false,
    }),
    ...overrides,
  };
}

class InMemoryMockWorker implements LocalAiWorkerLike {
  onmessage: ((event: MessageEvent<LocalAiWorkerResponse>) => void) | null = null;
  onerror: ((event: ErrorEvent) => void) | null = null;
  readonly posted: LocalAiWorkerRequest[] = [];
  terminated = false;

  private readonly handler: (
    event: Pick<MessageEvent<LocalAiWorkerRequest>, 'data'>,
  ) => Promise<void>;

  constructor(
    handler: (
      event: Pick<MessageEvent<LocalAiWorkerRequest>, 'data'>,
    ) => Promise<void>,
  ) {
    this.handler = handler;
  }

  postMessage(message: LocalAiWorkerRequest): void {
    this.posted.push(message);
    void this.handler({ data: message });
  }

  emitError(message: string): void {
    this.onerror?.({ message } as ErrorEvent);
  }

  terminate(): void {
    this.terminated = true;
  }
}

function createMockCacheStorage(
  initialBuckets: Record<
    string,
    Array<{ url: string; contentLength?: string }>
  >,
): {
  storage: CacheStorageLike;
  buckets: Map<string, Array<{ url: string; contentLength?: string }>>;
} {
  const buckets = new Map<
    string,
    Array<{ url: string; contentLength?: string }>
  >(Object.entries(initialBuckets));

  const storage: CacheStorageLike = {
    async keys() {
      return [...buckets.keys()];
    },
    async open(name: string) {
      const entries = buckets.get(name) ?? [];
      return {
        async keys() {
          return entries.map((e) => ({ url: e.url }) as Request);
        },
        async match(req: RequestInfo | URL) {
          const url = typeof req === 'string' ? req : (req as Request).url;
          const found = entries.find((e) => e.url === url);
          if (!found) {
            return undefined;
          }
          return {
            headers: {
              get(header: string) {
                if (header.toLowerCase() === 'content-length') {
                  return found.contentLength ?? null;
                }
                return null;
              },
            },
          } as unknown as Response;
        },
      } as unknown as Cache;
    },
    async delete(name: string) {
      return buckets.delete(name);
    },
  };

  return { storage, buckets };
}

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('protocol & manifest', () => {
  it('defines SmolLM2-135M-Instruct manifest and full state machine', () => {
    expect(LOCAL_AI_MODEL_ID).toBe('onnx-community/SmolLM2-135M-Instruct-ONNX');
    expect(LOCAL_AI_MODEL_MANIFEST.modelId).toBe(LOCAL_AI_MODEL_ID);
    expect(LOCAL_AI_MODEL_MANIFEST.displayName).toBe('SmolLM2-135M-Instruct');
    expect(LOCAL_AI_MODEL_MANIFEST.webgpuDtype).toBe('q4f16');
    expect(LOCAL_AI_MODEL_MANIFEST.wasmDtype).toBe('q8');
    expect(LOCAL_AI_MODEL_MANIFEST.approxMinSizeMb).toBe(110);
    expect(LOCAL_AI_MODEL_MANIFEST.approxMaxSizeMb).toBe(135);
    expect(LOCAL_AI_MODEL_MANIFEST.approxSizeLabel).toBe('~112-130 MB');
    expect(LOCAL_AI_MODEL_MANIFEST.description).toContain('135M parameter model');
    expect(LOCAL_AI_MODEL_MANIFEST.allowedHosts).toEqual([
      'huggingface.co',
      '*.hf.co',
      'cas-bridge.xethub.hf.co',
    ]);
    expect(LOCAL_AI_STATES).toEqual([
      'idle',
      'downloading',
      'ready',
      'inferring',
      'error',
      'unsupported',
    ]);
  });
});

describe('LocalAiClient strict opt-in & lifecycle', () => {
  it('triggers zero workers, network fetches, or model loads before enableLocalAI()', async () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal('fetch', fetchSpy);

    const workerFactory = vi.fn(() => {
      throw new Error('Worker must not be created before opt-in');
    });

    const client = new LocalAiClient({ workerFactory });
    expect(client.getStatus().state).toBe('idle');

    const summary = makeSampleSummary();
    const insight = await client.explainSession(summary);

    expect(workerFactory).not.toHaveBeenCalled();
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(client.getStatus().state).toBe('idle');
    expect(insight).toEqual(classifySessionHeuristic(summary));
    expect(insight.source).toBe('heuristic');
  });

  it('transitions idle -> downloading -> ready -> inferring -> ready on opt-in', async () => {
    const summary = makeSampleSummary();
    const observedStates: LocalAiState[] = [];
    const seenProgress: number[] = [];

    const pipelineMock = vi.fn(async (_task, _model, opts) => {
      opts?.progress_callback?.({
        status: 'progress',
        file: 'model_q4f16.onnx',
        progress: 50,
        loaded: 100,
        total: 200,
      });
      return async () => [
        {
          generated_text: JSON.stringify({
            category: 'PQC-Secured API',
            explanation:
              'TLS 1.3 session uses hybrid X25519MLKEM768 key exchange.',
            filterChip: {
              label: 'Filter PQC',
              filterExpr: 'tls.pqc == true',
            },
            confidence: 0.96,
          }),
        },
      ];
    });

    const handler = createLocalAiWorkerHandler(
      (msg) => worker.onmessage?.({ data: msg } as MessageEvent<LocalAiWorkerResponse>),
      {
        loadTransformers: async () =>
          ({ pipeline: pipelineMock }) as unknown as TransformersModuleLike,
        getNavigator: () => ({
          gpu: {
            requestAdapter: async () => ({
              name: 'mock-gpu',
              features: new Set(['shader-f16']),
              requestDevice: async () => ({ destroy: vi.fn() }),
            }),
          },
        }),
        isWasmSupported: () => true,
      },
    );
    const worker = new InMemoryMockWorker(handler);
    const workerFactory = vi.fn(() => worker);

    const client = new LocalAiClient({ workerFactory });
    client.subscribe((status) => {
      observedStates.push(status.state);
      if (status.progress?.progress !== undefined) {
        seenProgress.push(status.progress.progress);
      }
    });

    const readyStatus = await client.enableLocalAI();
    expect(readyStatus.state).toBe('ready');
    expect(readyStatus.backend).toBe('webgpu');
    expect(workerFactory).toHaveBeenCalledTimes(1);
    expect(pipelineMock).toHaveBeenCalledWith(
      'text-generation',
      'onnx-community/SmolLM2-135M-Instruct-ONNX',
      expect.objectContaining({
        device: 'webgpu',
        dtype: 'q4f16',
      }),
    );
    expect(seenProgress).toContain(50);

    // Calling enableLocalAI again while ready is a no-op.
    await client.enableLocalAI();
    expect(workerFactory).toHaveBeenCalledTimes(1);

    const insight = await client.explainSession(summary);
    expect(insight.source).toBe('local-llm-webgpu');
    expect(insight.category).toBe('PQC-Secured API');
    expect(insight.filterChip.filterExpr).toBe('tls.pqc == true');
    expect(client.getStatus().state).toBe('ready');
    expect(observedStates).toContain('downloading');
    expect(observedStates).toContain('ready');
    expect(observedStates).toContain('inferring');
  });

  it('reports unsupported when neither WebGPU nor WebAssembly is available', async () => {
    const handler = createLocalAiWorkerHandler(
      (msg) => worker.onmessage?.({ data: msg } as MessageEvent<LocalAiWorkerResponse>),
      {
        loadTransformers: async () => {
          throw new Error('Should not load transformers when unsupported');
        },
        getNavigator: () => undefined,
        isWasmSupported: () => false,
      },
    );
    const worker = new InMemoryMockWorker(handler);
    const client = new LocalAiClient({ workerFactory: () => worker });

    const status = await client.enableLocalAI();
    expect(status.state).toBe('unsupported');
    expect(worker.terminated).toBe(true);

    const summary = makeSampleSummary();
    expect(await client.explainSession(summary)).toEqual(
      classifySessionHeuristic(summary),
    );
  });

  it('transitions to error on worker crash and falls back to heuristics', async () => {
    const worker = new InMemoryMockWorker(async () => {
      // Simulate worker crash before init_result.
    });
    const client = new LocalAiClient({ workerFactory: () => worker });
    const initPromise = client.enableLocalAI();

    worker.emitError('OOM in worker');
    const status = await initPromise;

    expect(status.state).toBe('error');
    expect(status.error).toContain('OOM');

    const summary = makeSampleSummary();
    expect(await client.explainSession(summary)).toEqual(
      classifySessionHeuristic(summary),
    );
  });
});

describe('Worker WebGPU -> WASM fallback & inference resilience', () => {
  it('falls back to WASM (q8) when navigator.gpu has no adapter', async () => {
    const pipelineCalls: Array<{ device?: string; dtype?: string }> = [];
    const pipelineMock = vi.fn(async (_task, _model, opts) => {
      pipelineCalls.push({ device: opts?.device, dtype: opts?.dtype });
      return async () => [
        {
          generated_text: JSON.stringify({
            category: 'Encrypted Web/API',
            explanation: 'Encrypted TLS session to api.example.com.',
            filterChip: { label: 'Isolate TLS', filterExpr: 'proto == tls' },
            confidence: 0.82,
          }),
        },
      ];
    });

    const responses: LocalAiWorkerResponse[] = [];
    const handler = createLocalAiWorkerHandler((msg) => responses.push(msg), {
      loadTransformers: async () =>
        ({ pipeline: pipelineMock }) as unknown as TransformersModuleLike,
      getNavigator: () => ({ gpu: { requestAdapter: async () => null } }),
      isWasmSupported: () => true,
    });

    await handler({ data: { type: 'init', requestId: 'i1' } });
    expect(pipelineCalls).toEqual([{ device: 'wasm', dtype: 'q8' }]);
    expect(responses.find((r) => r.type === 'init_result')).toMatchObject({
      type: 'init_result',
      requestId: 'i1',
      ok: true,
      backend: 'wasm',
      diagnostic: {
        code: 'webgpu-unavailable-fallback-wasm',
        severity: 'warning',
      },
    });

    await handler({
      data: { type: 'infer', requestId: 'inf1', summary: makeSampleSummary() },
    });
    const inferRes = responses.find((r) => r.type === 'infer_result');
    expect(inferRes?.type === 'infer_result' && inferRes.insight.source).toBe(
      'local-llm-wasm',
    );
  });

  it('skips q4f16 and falls straight to WASM (q8) in a single pipeline() call when WebGPU lacks shader-f16', async () => {
    const pipelineCalls: Array<{ device?: string; dtype?: string }> = [];
    const pipelineMock = vi.fn(async (_task, _model, opts) => {
      pipelineCalls.push({ device: opts?.device, dtype: opts?.dtype });
      return async () => '[]';
    });

    const navWithoutF16 = {
      gpu: {
        requestAdapter: async () => ({
          features: new Set<string>(['timestamp-query']),
          requestDevice: async () => ({ destroy: vi.fn() }),
        }),
      },
    };
    await expect(detectWebGpuCapabilities(navWithoutF16)).resolves.toEqual({
      supported: true,
      hasShaderF16: false,
    });
    await expect(detectWebGpuSupport(navWithoutF16)).resolves.toBe(true);

    const responses: LocalAiWorkerResponse[] = [];
    const handler = createLocalAiWorkerHandler((msg) => responses.push(msg), {
      loadTransformers: async () =>
        ({ pipeline: pipelineMock }) as unknown as TransformersModuleLike,
      getNavigator: () => navWithoutF16,
      isWasmSupported: () => true,
    });

    await handler({ data: { type: 'init', requestId: 'i-no-f16' } });
    expect(pipelineCalls).toEqual([{ device: 'wasm', dtype: 'q8' }]);
    const initResult = responses.find((r) => r.type === 'init_result');
    expect(initResult).toMatchObject({
      type: 'init_result',
      requestId: 'i-no-f16',
      ok: true,
      backend: 'wasm',
      diagnostic: {
        code: 'webgpu-unavailable-fallback-wasm',
        severity: 'warning',
      },
    });
    expect(
      initResult?.type === 'init_result' && initResult.diagnostic?.message,
    ).toContain('shader-f16');
  });

  it('emits fallbackToWasm without retrying WASM in the same worker when WebGPU pipeline initialization throws', async () => {
    const pipelineCalls: Array<{ device?: string; dtype?: string }> = [];
    const pipelineMock = vi.fn(async (_task, _model, opts) => {
      pipelineCalls.push({ device: opts?.device, dtype: opts?.dtype });
      if (opts?.device === 'webgpu') {
        throw new Error('WebGPU shader compilation failed');
      }
      return async () => '[]';
    });

    const responses: LocalAiWorkerResponse[] = [];
    const handler = createLocalAiWorkerHandler((msg) => responses.push(msg), {
      loadTransformers: async () =>
        ({ pipeline: pipelineMock }) as unknown as TransformersModuleLike,
      getNavigator: () => ({
        gpu: {
          requestAdapter: async () => ({
            name: 'broken-gpu',
            features: new Set(['shader-f16']),
            requestDevice: async () => ({ destroy: vi.fn() }),
          }),
        },
      }),
      isWasmSupported: () => true,
    });

    await handler({ data: { type: 'init', requestId: 'i2' } });
    expect(pipelineCalls).toEqual([{ device: 'webgpu', dtype: 'q4f16' }]);
    expect(responses.some((r) => r.type === 'state' && r.state === 'error')).toBe(
      false,
    );
    expect(responses.find((r) => r.type === 'init_result')).toMatchObject({
      type: 'init_result',
      requestId: 'i2',
      ok: false,
      fallbackToWasm: true,
      error: 'WebGPU shader compilation failed',
      diagnostic: {
        code: 'webgpu-init-failed-fallback-wasm',
        severity: 'warning',
        detail: 'WebGPU shader compilation failed',
      },
    });
  });

  it('shouldPreferWasmBackend detects mobile/iOS/iPadOS/Android and returns false on desktop', () => {
    expect(shouldPreferWasmBackend(undefined)).toBe(false);
    // iPhone Safari
    expect(
      shouldPreferWasmBackend({
        userAgent:
          'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1',
        platform: 'iPhone',
        maxTouchPoints: 5,
      }),
    ).toBe(true);
    // iPadOS classic UA
    expect(
      shouldPreferWasmBackend({
        userAgent:
          'Mozilla/5.0 (iPad; CPU OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1',
        platform: 'iPad',
        maxTouchPoints: 5,
      }),
    ).toBe(true);
    // iPadOS desktop-mode (MacIntel/Macintosh + maxTouchPoints > 1)
    expect(
      shouldPreferWasmBackend({
        userAgent:
          'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15',
        platform: 'MacIntel',
        maxTouchPoints: 5,
      }),
    ).toBe(true);
    // Android Chrome
    expect(
      shouldPreferWasmBackend({
        userAgent:
          'Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36',
        platform: 'Linux armv8l',
        maxTouchPoints: 5,
      }),
    ).toBe(true);
    // Desktop Chrome / Firefox / Edge / Safari
    expect(
      shouldPreferWasmBackend({
        userAgent:
          'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36',
        platform: 'MacIntel',
        maxTouchPoints: 0,
      }),
    ).toBe(false);
    expect(
      shouldPreferWasmBackend({
        userAgent:
          'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0',
        platform: 'Win32',
        maxTouchPoints: 0,
      }),
    ).toBe(false);
    expect(
      shouldPreferWasmBackend({
        userAgent:
          'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36 Edg/124.0.0.0',
        platform: 'Win32',
        maxTouchPoints: 0,
      }),
    ).toBe(false);
  });

  it('detectWebGpuCapabilities probes requestDevice(), handles failures, and destroys device on success', async () => {
    const destroySpy = vi.fn();
    await expect(
      detectWebGpuCapabilities({
        gpu: {
          requestAdapter: async () => ({
            features: new Set(['shader-f16']),
            requestDevice: async () => ({ destroy: destroySpy }),
          }),
        },
      }),
    ).resolves.toEqual({ supported: true, hasShaderF16: true });
    expect(destroySpy).toHaveBeenCalledTimes(1);

    await expect(
      detectWebGpuCapabilities({
        gpu: {
          requestAdapter: async () => ({
            features: new Set(['shader-f16']),
          }),
        },
      }),
    ).resolves.toEqual({ supported: false, hasShaderF16: false });

    await expect(
      detectWebGpuCapabilities({
        gpu: {
          requestAdapter: async () => ({
            features: new Set(['shader-f16']),
            requestDevice: async () => null,
          }),
        },
      }),
    ).resolves.toEqual({ supported: false, hasShaderF16: false });

    await expect(
      detectWebGpuCapabilities({
        gpu: {
          requestAdapter: async () => ({
            features: new Set(['shader-f16']),
            requestDevice: async () => {
              throw new Error('Device creation failed');
            },
          }),
        },
      }),
    ).resolves.toEqual({ supported: false, hasShaderF16: false });
  });

  it('worker skips WebGPU probing and configures single-thread WASM q8 when preferredBackend is wasm or on mobile', async () => {
    const requestAdapterSpy = vi.fn(async () => ({
      features: new Set(['shader-f16']),
      requestDevice: async () => ({ destroy: vi.fn() }),
    }));
    const pipelineCalls: Array<{ device?: string; dtype?: string }> = [];
    const wasmEnv = { wasmPaths: '', numThreads: 4, proxy: true };

    const responses: LocalAiWorkerResponse[] = [];
    const handler = createLocalAiWorkerHandler((msg) => responses.push(msg), {
      loadTransformers: async () =>
        ({
          env: { backends: { onnx: { wasm: wasmEnv } } },
          pipeline: (async (_task, _model, opts) => {
            pipelineCalls.push({ device: opts?.device, dtype: opts?.dtype });
            return async () => '[]';
          }) as TransformersModuleLike['pipeline'],
        }) as unknown as TransformersModuleLike,
      getNavigator: () => ({
        userAgent:
          'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15',
        gpu: { requestAdapter: requestAdapterSpy },
      }),
      isWasmSupported: () => true,
      getLocationHref: () => 'https://wasmshark.example/app',
    });

    await handler({ data: { type: 'init', requestId: 'i-mobile' } });
    expect(requestAdapterSpy).not.toHaveBeenCalled();
    expect(pipelineCalls).toEqual([{ device: 'wasm', dtype: 'q8' }]);
    expect(wasmEnv).toEqual({
      wasmPaths: 'https://wasmshark.example/onnx/',
      numThreads: 1,
      proxy: false,
    });
    expect(responses.find((r) => r.type === 'init_result')).toMatchObject({
      type: 'init_result',
      requestId: 'i-mobile',
      ok: true,
      backend: 'wasm',
    });
  });

  it('LocalAiClient terminates failed WebGPU worker, spawns fresh WASM worker, and preserves fallback diagnostic', async () => {
    const workers: InMemoryMockWorker[] = [];
    const observedSnapshots: Array<{ state: LocalAiState; code?: string }> = [];

    const workerFactory = vi.fn(() => {
      const workerIdx = workers.length;
      const handler = createLocalAiWorkerHandler(
        (msg) =>
          worker.onmessage?.({
            data: msg,
          } as MessageEvent<LocalAiWorkerResponse>),
        {
          loadTransformers: async () =>
            ({
              pipeline: (async (_task, _model, opts) => {
                if (workerIdx === 0 && opts?.device === 'webgpu') {
                  throw new Error('264782152');
                }
                return async () => '[]';
              }) as TransformersModuleLike['pipeline'],
            }) as unknown as TransformersModuleLike,
          getNavigator: () => ({
            gpu: {
              requestAdapter: async () => ({
                features: new Set(['shader-f16']),
                requestDevice: async () => ({ destroy: vi.fn() }),
              }),
            },
          }),
          isWasmSupported: () => true,
        },
      );
      const worker = new InMemoryMockWorker(handler);
      workers.push(worker);
      return worker;
    });

    const client = new LocalAiClient({ workerFactory });
    client.subscribe((s) => {
      observedSnapshots.push({ state: s.state, code: s.diagnostic?.code });
    });

    const readyStatus = await client.enableLocalAI();
    expect(workerFactory).toHaveBeenCalledTimes(2);
    expect(workers[0]?.terminated).toBe(true);
    expect(workers[1]?.terminated).toBe(false);
    expect(workers[1]?.posted[0]).toMatchObject({
      type: 'init',
      preferredBackend: 'wasm',
    });
    expect(observedSnapshots).toContainEqual({
      state: 'downloading',
      code: 'webgpu-init-failed-fallback-wasm',
    });
    expect(readyStatus.state).toBe('ready');
    expect(readyStatus.backend).toBe('wasm');
    expect(readyStatus.diagnostic).toMatchObject({
      code: 'webgpu-init-failed-fallback-wasm',
      severity: 'warning',
      detail: '264782152',
    });
  });

  it('LocalAiClient sends preferredBackend wasm on mobile and bounds fallback to at most one retry', async () => {
    const mobileWorker = new InMemoryMockWorker(async (event) => {
      if (event.data.type === 'init') {
        mobileWorker.onmessage?.({
          data: {
            type: 'init_result',
            requestId: event.data.requestId,
            ok: true,
            backend: 'wasm',
          },
        } as MessageEvent<LocalAiWorkerResponse>);
      }
    });
    const mobileClient = new LocalAiClient({
      workerFactory: () => mobileWorker,
      getNavigator: () => ({
        userAgent:
          'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15',
        platform: 'MacIntel',
        maxTouchPoints: 5,
      }),
    });
    const mobileStatus = await mobileClient.enableLocalAI();
    expect(mobileStatus.state).toBe('ready');
    expect(mobileStatus.backend).toBe('wasm');
    expect(mobileWorker.posted[0]).toMatchObject({
      type: 'init',
      preferredBackend: 'wasm',
    });

    // Bounded retry: if fresh WASM worker also fails, transition to error and stop.
    const failingWorkers: InMemoryMockWorker[] = [];
    const failingClient = new LocalAiClient({
      workerFactory: () => {
        const w = new InMemoryMockWorker(async (event) => {
          if (event.data.type === 'init') {
            w.onmessage?.({
              data: {
                type: 'init_result',
                requestId: event.data.requestId,
                ok: false,
                fallbackToWasm: true,
                error: 'Persistent init failure',
                diagnostic: {
                  code: 'webgpu-init-failed-fallback-wasm',
                  severity: 'warning',
                  message: 'WebGPU failed',
                },
              },
            } as MessageEvent<LocalAiWorkerResponse>);
          }
        });
        failingWorkers.push(w);
        return w;
      },
    });

    const errStatus = await failingClient.enableLocalAI();
    expect(failingWorkers).toHaveLength(2);
    expect(failingWorkers[0]?.terminated).toBe(true);
    expect(failingWorkers[1]?.terminated).toBe(true);
    expect(errStatus.state).toBe('error');
    expect(errStatus.error).toBe('Persistent init failure');
  });

  it('surfaces WebGPU-to-WASM fallback diagnostic and translates Failed to fetch errors on LocalAiClient', async () => {
    const fallbackHandler = createLocalAiWorkerHandler(
      (msg) =>
        fallbackWorker.onmessage?.({
          data: msg,
        } as MessageEvent<LocalAiWorkerResponse>),
      {
        loadTransformers: async () =>
          ({
            pipeline: async () => async () => [],
          }) as unknown as TransformersModuleLike,
        getNavigator: () => ({ gpu: { requestAdapter: async () => null } }),
        isWasmSupported: () => true,
      },
    );
    const fallbackWorker = new InMemoryMockWorker(fallbackHandler);
    const fallbackClient = new LocalAiClient({
      workerFactory: () => fallbackWorker,
    });

    const fallbackStatus = await fallbackClient.enableLocalAI();
    expect(fallbackStatus.state).toBe('ready');
    expect(fallbackStatus.backend).toBe('wasm');
    expect(fallbackStatus.diagnostic).toMatchObject({
      code: 'webgpu-unavailable-fallback-wasm',
      severity: 'warning',
    });

    const fetchFailHandler = createLocalAiWorkerHandler(
      (msg) =>
        fetchFailWorker.onmessage?.({
          data: msg,
        } as MessageEvent<LocalAiWorkerResponse>),
      {
        loadTransformers: async () =>
          ({
            pipeline: async () => {
              throw new TypeError('Failed to fetch');
            },
          }) as unknown as TransformersModuleLike,
        getNavigator: () => undefined,
        isWasmSupported: () => true,
      },
    );
    const fetchFailWorker = new InMemoryMockWorker(fetchFailHandler);
    const fetchFailClient = new LocalAiClient({
      workerFactory: () => fetchFailWorker,
    });

    const failStatus = await fetchFailClient.enableLocalAI();
    expect(failStatus.state).toBe('error');
    expect(failStatus.error).toContain('Content-Security-Policy');
    expect(failStatus.error).toContain('huggingface.co');
    expect(failStatus.diagnostic).toMatchObject({
      code: 'network-fetch-failed',
      severity: 'error',
    });
    expect(failStatus.diagnostic?.message).toContain('cas-bridge.xethub.hf.co');
  });

  it('rejects hallucinated, contradictory, ungrounded, or invalid-chip LLM output without substituting heuristic chips', async () => {
    const tlsSummary = makeSampleSummary();
    const legacySummary = buildSessionSummary({
      sessionId: 'sess-legacy',
      protocol: 'tls',
      dstPort: 443,
      tlsPosture: 'classical',
      tlsVersion: 'TLS 1.2',
      sni: 'legacy.example.com',
      packetCount: 10,
      byteCount: 1500,
    });

    // 1. Hallucinated SNI in filterExpr
    expect(
      parseModelInsightResponse(
        JSON.stringify({
          category: 'PQC-Secured API',
          explanation: 'TLS 1.3 session to api.example.com uses hybrid X25519MLKEM768.',
          filterChip: {
            label: 'Isolate Evil',
            filterExpr: 'tls.sni == "hallucinated.evil.example"',
          },
          confidence: 0.9,
        }),
        tlsSummary,
        'webgpu',
      ),
    ).toBeNull();

    // 2. Syntactically invalid filterExpr
    expect(
      parseModelInsightResponse(
        JSON.stringify({
          category: 'PQC-Secured API',
          explanation: 'TLS 1.3 session to api.example.com uses hybrid X25519MLKEM768.',
          filterChip: {
            label: 'Broken Chip',
            filterExpr: 'tls.sni == ',
          },
        }),
        tlsSummary,
        'webgpu',
      ),
    ).toBeNull();

    // 3. Stripped IP field in filterExpr
    expect(
      parseModelInsightResponse(
        JSON.stringify({
          category: 'PQC-Secured API',
          explanation: 'TLS 1.3 session to api.example.com uses hybrid X25519MLKEM768.',
          filterChip: {
            label: 'IP Chip',
            filterExpr: 'ip == 10.0.0.1',
          },
        }),
        tlsSummary,
        'webgpu',
      ),
    ).toBeNull();

    // 4. Contradictory categories
    expect(
      parseModelInsightResponse(
        JSON.stringify({
          category: 'PQC-Secured API',
          explanation: 'TLS 1.2 session to legacy.example.com uses classical posture.',
          filterChip: { label: 'TLS', filterExpr: 'proto == tls' },
        }),
        legacySummary,
        'wasm',
      ),
    ).toBeNull();

    expect(
      parseModelInsightResponse(
        JSON.stringify({
          category: 'Suspicious DNS / High Entropy',
          explanation: 'TLS session to api.example.com.',
          filterChip: { label: 'TLS', filterExpr: 'proto == tls' },
        }),
        tlsSummary,
        'wasm',
      ),
    ).toBeNull();

    expect(
      parseModelInsightResponse(
        JSON.stringify({
          category: 'Retransmit / Reset Anomaly',
          explanation: 'TLS session to api.example.com.',
          filterChip: { label: 'TLS', filterExpr: 'proto == tls' },
        }),
        tlsSummary,
        'wasm',
      ),
    ).toBeNull();

    // 5. Ungrounded explanation lacking concrete session facts
    expect(
      parseModelInsightResponse(
        JSON.stringify({
          category: 'PQC-Secured API',
          explanation: 'This network flow appears healthy and encrypted.',
          filterChip: { label: 'PQC', filterExpr: 'tls.pqc == true' },
        }),
        tlsSummary,
        'webgpu',
      ),
    ).toBeNull();

    // 6. Verify handleInfer falls back to heuristic (source: 'heuristic', fallbackUsed: true)
    const responses: LocalAiWorkerResponse[] = [];
    const handler = createLocalAiWorkerHandler((msg) => responses.push(msg), {
      loadTransformers: async () =>
        ({
          pipeline: async () => async () => [
            {
              generated_text: JSON.stringify({
                category: 'PQC-Secured API',
                explanation: 'TLS 1.3 session to api.example.com.',
                filterChip: {
                  label: 'Hallucinated',
                  filterExpr: 'tls.sni == "wrong.example.com"',
                },
              }),
            },
          ],
        }) as unknown as TransformersModuleLike,
      getNavigator: () => undefined,
      isWasmSupported: () => true,
    });

    await handler({ data: { type: 'init', requestId: 'i-hallucinated' } });
    await handler({
      data: { type: 'infer', requestId: 'inf-hallucinated', summary: tlsSummary },
    });
    const inferRes = responses.find(
      (r) => r.type === 'infer_result' && r.requestId === 'inf-hallucinated',
    );
    expect(inferRes).toMatchObject({
      type: 'infer_result',
      requestId: 'inf-hallucinated',
      fallbackUsed: true,
      insight: {
        ...classifySessionHeuristic(tlsSummary),
        source: 'heuristic',
      },
    });
  });

  it('falls back to classifySessionHeuristic on malformed JSON and on timeout', async () => {
    let mode: 'malformed' | 'timeout' = 'malformed';
    const summary = makeSampleSummary();
    const expectedHeuristic = classifySessionHeuristic(summary);

    const pipelineMock = vi.fn(async () => {
      return async () => {
        if (mode === 'malformed') {
          return [{ generated_text: 'not valid json { category: ???' }];
        }
        return new Promise(() => {
          // Never resolves to trigger timeout fallback.
        });
      };
    });

    const responses: LocalAiWorkerResponse[] = [];
    const handler = createLocalAiWorkerHandler((msg) => responses.push(msg), {
      loadTransformers: async () =>
        ({ pipeline: pipelineMock }) as unknown as TransformersModuleLike,
      getNavigator: () => undefined,
      isWasmSupported: () => true,
    });

    await handler({ data: { type: 'init', requestId: 'i3' } });

    await handler({
      data: { type: 'infer', requestId: 'bad-json', summary },
    });
    const malformedRes = responses.find(
      (r) => r.type === 'infer_result' && r.requestId === 'bad-json',
    );
    expect(malformedRes).toMatchObject({
      type: 'infer_result',
      requestId: 'bad-json',
      fallbackUsed: true,
      insight: expectedHeuristic,
    });

    mode = 'timeout';
    await handler({
      data: { type: 'infer', requestId: 'timed-out', summary, timeoutMs: 15 },
    });
    const timeoutRes = responses.find(
      (r) => r.type === 'infer_result' && r.requestId === 'timed-out',
    );
    expect(timeoutRes).toMatchObject({
      type: 'infer_result',
      requestId: 'timed-out',
      fallbackUsed: true,
      insight: expectedHeuristic,
    });
    expect(responses[responses.length - 2]).toMatchObject({
      type: 'state',
      state: 'ready',
    });
  });
});

describe('Cache Storage helpers & disableAndClearCache', () => {
  it('inspects and clears only transformers/model cache buckets', async () => {
    const { storage, buckets } = createMockCacheStorage({
      'transformers-cache': [
        { url: 'https://huggingface.co/model.onnx', contentLength: '2048' },
        { url: 'https://huggingface.co/tokenizer.json', contentLength: '512' },
      ],
      'wasmshark-app-shell-v1': [
        { url: '/wasm/wasmshark.wasm', contentLength: '99999' },
      ],
    });

    const before = await getModelCacheStatus(storage);
    expect(before).toEqual({
      supported: true,
      cached: true,
      entryCount: 2,
      totalBytes: 2560,
      cacheNames: ['transformers-cache'],
    });

    const cleared = await clearModelCache(storage);
    expect(cleared).toEqual({
      supported: true,
      cleared: true,
      deletedBuckets: ['transformers-cache'],
    });
    expect(buckets.has('transformers-cache')).toBe(false);
    expect(buckets.has('wasmshark-app-shell-v1')).toBe(true);

    const after = await getModelCacheStatus(storage);
    expect(after.cached).toBe(false);
    expect(after.entryCount).toBe(0);
  });

  it('disableAndClearCache terminates worker, resets state to idle, and clears model cache', async () => {
    const { storage, buckets } = createMockCacheStorage({
      'transformers-cache': [
        { url: 'https://huggingface.co/weights.onnx', contentLength: '4096' },
      ],
      'unrelated-bucket': [{ url: '/index.html', contentLength: '100' }],
    });

    const handler = createLocalAiWorkerHandler(
      (msg) => worker.onmessage?.({ data: msg } as MessageEvent<LocalAiWorkerResponse>),
      {
        loadTransformers: async () =>
          ({
            pipeline: async () => async () => [],
          }) as unknown as TransformersModuleLike,
        getNavigator: () => undefined,
        isWasmSupported: () => true,
      },
    );
    const worker = new InMemoryMockWorker(handler);
    const client = new LocalAiClient({
      workerFactory: () => worker,
      cacheStorage: storage,
    });

    await client.enableLocalAI();
    expect(client.getStatus().state).toBe('ready');

    const clearResult = await client.disableAndClearCache();
    expect(clearResult.cleared).toBe(true);
    expect(worker.terminated).toBe(true);
    expect(client.getStatus().state).toBe('idle');
    expect(buckets.has('transformers-cache')).toBe(false);
    expect(buckets.has('unrelated-bucket')).toBe(true);

    const summary = makeSampleSummary();
    expect(await client.explainSession(summary)).toEqual(
      classifySessionHeuristic(summary),
    );
  });

  it('returns unsupported status gracefully when Cache Storage is unavailable', async () => {
    expect(await getModelCacheStatus(null)).toEqual({
      supported: false,
      cached: false,
      entryCount: 0,
      totalBytes: 0,
      cacheNames: [],
    });
    expect(await clearModelCache(null)).toEqual({
      supported: false,
      cleared: false,
      deletedBuckets: [],
    });
  });
});
