import { describe, expect, it, vi } from 'vitest';
import type { SessionSummary } from '../../ai/classifier/index.ts';
import {
  LocalAiClient,
  type CacheStorageLike,
  type LocalAiWorkerLike,
  type LocalAiWorkerRequest,
  type LocalAiWorkerResponse,
} from '../../ai/runtime/index.ts';
import { parseFilter } from '../../filter/index.ts';
import { createMockDoc, MockElement } from '../mockDom.ts';
import {
  createAiOptInControls,
  createSessionInsightPanel,
} from './index.ts';

class MockWorker implements LocalAiWorkerLike {
  onmessage: ((event: MessageEvent<LocalAiWorkerResponse>) => void) | null = null;
  onerror: ((event: ErrorEvent) => void) | null = null;
  readonly posted: LocalAiWorkerRequest[] = [];
  terminated = false;

  postMessage(message: LocalAiWorkerRequest): void {
    this.posted.push(message);
  }

  terminate(): void {
    this.terminated = true;
  }

  emit(data: LocalAiWorkerResponse): void {
    this.onmessage?.({ data } as MessageEvent<LocalAiWorkerResponse>);
  }
}

function createMockCacheStorage(initialBuckets: string[]): {
  storage: CacheStorageLike;
  buckets: Set<string>;
} {
  const buckets = new Set(initialBuckets);
  return {
    buckets,
    storage: {
      keys: async () => [...buckets],
      open: async () => ({}) as Cache,
      delete: async (key: string) => buckets.delete(key),
    },
  };
}

const LEGACY_TLS_SESSION: SessionSummary = {
  sessionId: 'sess-hndl-1',
  protocol: 'TLS',
  srcPort: 51234,
  dstPort: 443,
  sni: 'legacy.example.com',
  tlsVersion: 'TLSv1.2',
  tlsPosture: 'classical',
  ja4: 't12d1516h2_deadbeef',
  packetCount: 18,
  byteCount: 4096,
  hasRetransmit: false,
  hasReset: false,
  anomalyFlags: [],
};

const PQC_SESSION: SessionSummary = {
  sessionId: 'sess-pqc-1',
  protocol: 'TLS',
  srcPort: 52000,
  dstPort: 443,
  sni: 'pqc.example.com',
  tlsVersion: 'TLSv1.3',
  tlsPosture: 'pqc',
  pqcKeyExchange: 'X25519MLKEM768',
  packetCount: 14,
  byteCount: 3200,
  hasRetransmit: false,
  hasReset: false,
  anomalyFlags: [],
};

describe('AiOptInControls', () => {
  it('displays ~112-130 MB model size before opt-in and never auto-loads on mount', () => {
    const doc = createMockDoc();
    const container = new MockElement('div');
    const workerFactory = vi.fn(() => new MockWorker());
    const client = new LocalAiClient({ workerFactory });
    const enableSpy = vi.spyOn(client, 'enableLocalAI');

    const controls = createAiOptInControls(container as unknown as HTMLElement, {
      client,
      doc,
    });

    const root = controls.root as unknown as MockElement;
    const sizeText = root.findAll((el) => el.classList.contains('ai-model-size'))[0]!;
    const enableBtn = root.findAll((el) => el.classList.contains('ai-enable-button'))[0]!;
    const backendBadge = root.findAll((el) => el.classList.contains('ai-backend-badge'))[0]!;

    expect(enableSpy).not.toHaveBeenCalled();
    expect(workerFactory).not.toHaveBeenCalled();
    expect(sizeText.textContent).toContain('~112-130 MB');
    expect(enableBtn.textContent).toBe('Enable Local AI (WebGPU)');
    expect(enableBtn.disabled).toBe(false);
    expect(backendBadge.textContent).toBe('Off (Heuristic)');

    controls.dispose();
  });

  it('tracks live download progress, switches backend status, and clears cached model on one click', async () => {
    const doc = createMockDoc();
    const container = new MockElement('div');
    const worker = new MockWorker();
    const { storage, buckets } = createMockCacheStorage([
      'transformers-cache',
      'unrelated-bucket',
    ]);
    const client = new LocalAiClient({
      workerFactory: () => worker,
      cacheStorage: storage,
    });
    const onCacheCleared = vi.fn();

    const controls = createAiOptInControls(container as unknown as HTMLElement, {
      client,
      doc,
      onCacheCleared,
    });

    const root = controls.root as unknown as MockElement;
    const enableBtn = root.findAll((el) => el.classList.contains('ai-enable-button'))[0]!;
    const clearBtn = root.findAll((el) => el.classList.contains('ai-clear-cache-button'))[0]!;
    const progressContainer = root.findAll((el) =>
      el.classList.contains('ai-progress-container'),
    )[0]!;
    const progressBar = root.findAll((el) => el.classList.contains('ai-progress-bar'))[0]!;
    const progressLabel = root.findAll((el) =>
      el.classList.contains('ai-progress-label'),
    )[0]!;
    const backendBadge = root.findAll((el) => el.classList.contains('ai-backend-badge'))[0]!;

    enableBtn.click();
    expect(worker.posted).toHaveLength(1);
    expect(worker.posted[0]?.type).toBe('init');
    expect(progressContainer.hidden).toBe(false);
    expect(enableBtn.disabled).toBe(true);

    worker.emit({
      type: 'progress',
      progress: {
        status: 'progress',
        file: 'onnx/model_q4f16.onnx',
        progress: 64,
        loaded: 160 * 1024 * 1024,
        total: 250 * 1024 * 1024,
      },
    });

    expect(progressBar.style.width).toBe('64%');
    expect(progressLabel.textContent).toContain('64%');
    expect(progressLabel.textContent).toContain('onnx/model_q4f16.onnx');

    const initReq = worker.posted[0]!;
    worker.emit({
      type: 'init_result',
      requestId: initReq.requestId!,
      ok: true,
      backend: 'webgpu',
    });

    await vi.waitFor(() => {
      expect(backendBadge.textContent).toBe('WebGPU');
    });
    expect(progressContainer.hidden).toBe(true);

    clearBtn.click();
    await vi.waitFor(() => {
      expect(onCacheCleared).toHaveBeenCalledTimes(1);
    });

    expect(worker.terminated).toBe(true);
    expect(buckets.has('transformers-cache')).toBe(false);
    expect(buckets.has('unrelated-bucket')).toBe(true);
    expect(backendBadge.textContent).toBe('Off (Heuristic)');
    expect(enableBtn.disabled).toBe(false);

    controls.dispose();
  });
});

describe('SessionInsightPanel', () => {
  it('renders instant Heuristic insights before opt-in and switches badge to Local LLM (WebGPU) once ready', async () => {
    const doc = createMockDoc();
    const container = new MockElement('div');
    const worker = new MockWorker();
    const client = new LocalAiClient({
      workerFactory: () => worker,
    });

    const panel = createSessionInsightPanel(container as unknown as HTMLElement, {
      client,
      doc,
    });

    const root = panel.root as unknown as MockElement;
    const categoryEl = root.findAll((el) =>
      el.classList.contains('ai-insight-category'),
    )[0]!;
    const badgeEl = root.findAll((el) =>
      el.classList.contains('ai-provenance-badge'),
    )[0]!;
    const explanationEl = root.findAll((el) =>
      el.classList.contains('ai-insight-explanation'),
    )[0]!;

    await panel.setSession(LEGACY_TLS_SESSION);

    expect(categoryEl.textContent).toBe('HNDL-Exposed Legacy TLS');
    expect(badgeEl.textContent).toBe('Deterministic Heuristic');
    expect(badgeEl.dataset.source).toBe('heuristic');
    expect(explanationEl.textContent.length).toBeGreaterThan(20);

    // Now opt in and initialize WebGPU backend.
    const enablePromise = client.enableLocalAI();
    const initReq = worker.posted[0]!;
    worker.emit({
      type: 'init_result',
      requestId: initReq.requestId!,
      ok: true,
      backend: 'webgpu',
    });
    await enablePromise;

    // Panel auto-upgrades the active session using LocalAiClient.
    await vi.waitFor(() => {
      const inferReq = worker.posted.find((m) => m.type === 'infer');
      expect(inferReq).toBeDefined();
    });

    const inferReq = worker.posted.find((m) => m.type === 'infer')!;
    worker.emit({
      type: 'infer_result',
      requestId: inferReq.requestId!,
      fallbackUsed: false,
      insight: {
        category: 'HNDL-Exposed Legacy TLS',
        explanation:
          'This session negotiates classical TLSv1.2 without post-quantum key exchange. Prioritize migrating legacy.example.com to hybrid ML-KEM.',
        source: 'local-llm-webgpu',
        filterChip: {
          label: 'Filter HNDL-Exposed TLS',
          filterExpr: 'tls.posture == classical || tls.posture == legacy',
        },
      },
    });

    await vi.waitFor(() => {
      expect(badgeEl.textContent).toBe('On-Device LLM (WebGPU)');
    });
    expect(badgeEl.dataset.source).toBe('local-llm-webgpu');
    expect(explanationEl.textContent).toContain('hybrid ML-KEM');

    panel.dispose();
  });

  it('invokes onApplyFilter with a valid filter expression when the filter chip is clicked', async () => {
    const doc = createMockDoc();
    const container = new MockElement('div');
    const appliedFilters: string[] = [];

    const panel = createSessionInsightPanel(container as unknown as HTMLElement, {
      doc,
      onApplyFilter: (expr) => appliedFilters.push(expr),
    });

    await panel.setSession(PQC_SESSION);

    const root = panel.root as unknown as MockElement;
    const chipBtn = root.findAll((el) => el.classList.contains('ai-filter-chip'))[0]!;
    const badgeEl = root.findAll((el) =>
      el.classList.contains('ai-provenance-badge'),
    )[0]!;

    expect(badgeEl.textContent).toBe('Deterministic Heuristic');
    expect(chipBtn.textContent.length).toBeGreaterThan(0);

    chipBtn.click();

    expect(appliedFilters).toHaveLength(1);
    const parsed = parseFilter(appliedFilters[0]!);
    expect(parsed.diagnostics).toEqual([]);
    expect(parsed.ast).not.toBeNull();

    panel.dispose();
  });

  it('supports WASM backend badge, ignores stale async responses, and reverts to Heuristic on cache clear', async () => {
    const doc = createMockDoc();
    const container = new MockElement('div');
    const worker = new MockWorker();
    const { storage } = createMockCacheStorage(['transformers-cache']);
    const client = new LocalAiClient({
      workerFactory: () => worker,
      cacheStorage: storage,
    });

    const controls = createAiOptInControls(container as unknown as HTMLElement, {
      client,
      doc,
    });
    const panel = createSessionInsightPanel(container as unknown as HTMLElement, {
      client,
      doc,
    });

    const enablePromise = client.enableLocalAI();
    const initReq = worker.posted[0]!;
    worker.emit({
      type: 'init_result',
      requestId: initReq.requestId!,
      ok: true,
      backend: 'wasm',
    });
    await enablePromise;

    const controlsRoot = controls.root as unknown as MockElement;
    const backendBadge = controlsRoot.findAll((el) =>
      el.classList.contains('ai-backend-badge'),
    )[0]!;
    expect(backendBadge.textContent).toBe('WASM');

    const panelRoot = panel.root as unknown as MockElement;
    const badgeEl = panelRoot.findAll((el) =>
      el.classList.contains('ai-provenance-badge'),
    )[0]!;
    const categoryEl = panelRoot.findAll((el) =>
      el.classList.contains('ai-insight-category'),
    )[0]!;

    // Start inference for LEGACY_TLS_SESSION, then immediately switch to PQC_SESSION.
    const firstPromise = panel.setSession(LEGACY_TLS_SESSION);
    const secondPromise = panel.setSession(PQC_SESSION);

    const inferReqs = worker.posted.filter((m) => m.type === 'infer');
    expect(inferReqs).toHaveLength(2);

    // Resolve the second (active) request with Local LLM (WASM), then resolve the stale first request.
    worker.emit({
      type: 'infer_result',
      requestId: inferReqs[1]!.requestId!,
      fallbackUsed: false,
      insight: {
        category: 'PQC-Secured API',
        explanation:
          'Session uses TLS 1.3 with X25519MLKEM768 hybrid key exchange. No post-quantum action required.',
        source: 'local-llm-wasm',
        filterChip: {
          label: 'Filter PQC Flows',
          filterExpr: 'tls.posture == pqc || tls.posture == hybrid',
        },
      },
    });
    await secondPromise;

    worker.emit({
      type: 'infer_result',
      requestId: inferReqs[0]!.requestId!,
      fallbackUsed: false,
      insight: {
        category: 'HNDL-Exposed Legacy TLS',
        explanation: 'Stale response that must be ignored.',
        source: 'local-llm-wasm',
        filterChip: {
          label: 'Filter Legacy',
          filterExpr: 'tls.posture == legacy',
        },
      },
    });
    await firstPromise;

    expect(categoryEl.textContent).toBe('PQC-Secured API');
    expect(badgeEl.textContent).toBe('On-Device LLM (WASM)');

    await controls.clearCache();
    expect(badgeEl.textContent).toBe('Deterministic Heuristic');

    panel.dispose();
    controls.dispose();
  });
});
