import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  buildSessionSummary,
  classifySessionHeuristic,
  type SessionSummary,
} from '../classifier/index.ts';
import {
  clearModelCache,
  createLocalAiWorkerHandler,
  getModelCacheStatus,
  LOCAL_AI_MODEL_ID,
  LOCAL_AI_MODEL_MANIFEST,
  LOCAL_AI_STATES,
  LocalAiClient,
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
  it('defines SmolLM2-360M-Instruct manifest and full state machine', () => {
    expect(LOCAL_AI_MODEL_MANIFEST.modelId).toBe(LOCAL_AI_MODEL_ID);
    expect(LOCAL_AI_MODEL_MANIFEST.webgpuDtype).toBe('q4f16');
    expect(LOCAL_AI_MODEL_MANIFEST.wasmDtype).toBe('q4');
    expect(LOCAL_AI_MODEL_MANIFEST.approxMinSizeMb).toBe(200);
    expect(LOCAL_AI_MODEL_MANIFEST.approxMaxSizeMb).toBe(350);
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
          gpu: { requestAdapter: async () => ({ name: 'mock-gpu' }) },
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
  it('falls back to WASM (q4) when navigator.gpu has no adapter', async () => {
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
    expect(pipelineCalls).toEqual([{ device: 'wasm', dtype: 'q4' }]);
    expect(responses.find((r) => r.type === 'init_result')).toEqual({
      type: 'init_result',
      requestId: 'i1',
      ok: true,
      backend: 'wasm',
    });

    await handler({
      data: { type: 'infer', requestId: 'inf1', summary: makeSampleSummary() },
    });
    const inferRes = responses.find((r) => r.type === 'infer_result');
    expect(inferRes?.type === 'infer_result' && inferRes.insight.source).toBe(
      'local-llm-wasm',
    );
  });

  it('falls back to WASM (q4) when WebGPU pipeline initialization throws', async () => {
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
        gpu: { requestAdapter: async () => ({ name: 'broken-gpu' }) },
      }),
      isWasmSupported: () => true,
    });

    await handler({ data: { type: 'init', requestId: 'i2' } });
    expect(pipelineCalls).toEqual([
      { device: 'webgpu', dtype: 'q4f16' },
      { device: 'wasm', dtype: 'q4' },
    ]);
    expect(responses.find((r) => r.type === 'init_result')).toEqual({
      type: 'init_result',
      requestId: 'i2',
      ok: true,
      backend: 'wasm',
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
