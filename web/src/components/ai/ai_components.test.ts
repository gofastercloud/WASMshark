import { afterEach, describe, expect, it, vi } from 'vitest';
import type { SessionSummary } from '../../ai/classifier/index.ts';
import {
  LOCAL_AI_MODEL_MANIFEST,
  LocalAiClient,
  type LocalAiWorkerLike,
  type LocalAiWorkerRequest,
  type LocalAiWorkerResponse,
} from '../../ai/runtime/index.ts';
import { formatLocalAiError } from '../../ai/runtime/protocol.ts';
import { createMockDoc, MockElement } from '../mockDom.ts';
import {
  createAiOptInControls,
  createSessionInsightPanel,
  formatInsightSourceLabel,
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

const SAMPLE_SESSION: SessionSummary = {
  sessionId: 'sess-ui-1',
  protocol: 'TLS',
  srcPort: 51422,
  dstPort: 443,
  sni: 'api.example.com',
  tlsVersion: 'TLSv1.2',
  tlsPosture: 'classical',
  packetCount: 12,
  byteCount: 2400,
  hasRetransmit: false,
  hasReset: false,
  anomalyFlags: [],
};

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('AiOptInControls consent, progress, and diagnostics', () => {
  it('never calls enableLocalAI or fetch on mount and documents allowlisted Hugging Face origins', () => {
    const doc = createMockDoc();
    const container = new MockElement('div');
    const fetchSpy = vi.fn();
    vi.stubGlobal('fetch', fetchSpy);

    const workerFactory = vi.fn(() => new MockWorker());
    const client = new LocalAiClient({ workerFactory });
    const enableSpy = vi.spyOn(client, 'enableLocalAI');

    const controls = createAiOptInControls(container as unknown as HTMLElement, {
      client,
      doc,
    });

    expect(enableSpy).not.toHaveBeenCalled();
    expect(workerFactory).not.toHaveBeenCalled();
    expect(fetchSpy).not.toHaveBeenCalled();

    const root = controls.root as unknown as MockElement;
    const originsEl = root.findAll((el) =>
      el.classList.contains('ai-model-origins'),
    )[0]!;

    expect(originsEl.textContent).toContain('only after opt-in');
    expect(originsEl.textContent).toContain('Hugging Face');
    for (const host of LOCAL_AI_MODEL_MANIFEST.allowedHosts) {
      expect(originsEl.textContent).toContain(host);
    }

    controls.dispose();
  });

  it('renders live download progress percentage, filename, and bytes/MB', () => {
    const doc = createMockDoc();
    const container = new MockElement('div');
    const worker = new MockWorker();
    const client = new LocalAiClient({ workerFactory: () => worker });

    const controls = createAiOptInControls(container as unknown as HTMLElement, {
      client,
      doc,
    });

    const root = controls.root as unknown as MockElement;
    const enableBtn = root.findAll((el) =>
      el.classList.contains('ai-enable-button'),
    )[0]!;
    const progressContainer = root.findAll((el) =>
      el.classList.contains('ai-progress-container'),
    )[0]!;
    const progressBar = root.findAll((el) =>
      el.classList.contains('ai-progress-bar'),
    )[0]!;
    const progressLabel = root.findAll((el) =>
      el.classList.contains('ai-progress-label'),
    )[0]!;

    enableBtn.click();
    expect(progressContainer.hidden).toBe(false);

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
    expect(progressBar.getAttribute('aria-valuenow')).toBe('64');
    expect(progressLabel.textContent).toContain('64%');
    expect(progressLabel.textContent).toContain('onnx/model_q4f16.onnx');
    expect(progressLabel.textContent).toContain('160.0 / 250.0 MB');

    worker.emit({
      type: 'progress',
      progress: {
        status: 'progress',
        file: 'tokenizer.json',
        loaded: 512,
      },
    });
    expect(progressLabel.textContent).toContain('tokenizer.json');
    expect(progressLabel.textContent).toContain('512 B');

    controls.dispose();
  });

  it('surfaces WebGPU-to-WASM fallback and network/CSP diagnostics in the status area', async () => {
    const doc = createMockDoc();
    const container = new MockElement('div');
    const worker = new MockWorker();
    const client = new LocalAiClient({ workerFactory: () => worker });

    const controls = createAiOptInControls(container as unknown as HTMLElement, {
      client,
      doc,
    });

    const root = controls.root as unknown as MockElement;
    const statusEl = root.findAll((el) =>
      el.classList.contains('ai-status-text'),
    )[0]!;
    const diagnosticEl = root.findAll((el) =>
      el.classList.contains('ai-status-diagnostic'),
    )[0]!;
    const backendBadge = root.findAll((el) =>
      el.classList.contains('ai-backend-badge'),
    )[0]!;

    expect(diagnosticEl.hidden).toBe(true);

    // 1. WebGPU unavailable -> WASM fallback diagnostic
    const firstEnable = controls.enable();
    const firstReq = worker.posted[0]!;
    worker.emit({
      type: 'init_result',
      requestId: firstReq.requestId!,
      ok: true,
      backend: 'wasm',
      diagnostic: {
        code: 'webgpu-unavailable-fallback-wasm',
        severity: 'warning',
        message:
          'WebGPU is unavailable in this browser; falling back to WASM backend.',
      },
    });
    await firstEnable;

    expect(backendBadge.textContent).toBe('WASM');
    expect(statusEl.textContent).toContain('Ready (WASM backend)');
    expect(diagnosticEl.hidden).toBe(false);
    expect(diagnosticEl.dataset.code).toBe('webgpu-unavailable-fallback-wasm');
    expect(diagnosticEl.dataset.severity).toBe('warning');
    expect(diagnosticEl.textContent).toContain('falling back to WASM');

    // Clearing resets diagnostic
    await controls.clearCache();
    expect(diagnosticEl.hidden).toBe(true);
    expect(diagnosticEl.textContent).toBe('');

    // 2. Network / CSP blocked diagnostic
    const cspWorker = new MockWorker();
    const cspClient = new LocalAiClient({ workerFactory: () => cspWorker });
    const cspControls = createAiOptInControls(
      new MockElement('div') as unknown as HTMLElement,
      { client: cspClient, doc },
    );
    const cspRoot = cspControls.root as unknown as MockElement;
    const cspStatusEl = cspRoot.findAll((el) =>
      el.classList.contains('ai-status-text'),
    )[0]!;
    const cspDiagEl = cspRoot.findAll((el) =>
      el.classList.contains('ai-status-diagnostic'),
    )[0]!;

    const formatted = formatLocalAiError(new TypeError('Failed to fetch'));
    const failedEnable = cspControls.enable();
    const cspReq = cspWorker.posted[0]!;
    cspWorker.emit({
      type: 'init_result',
      requestId: cspReq.requestId!,
      ok: false,
      error: formatted.message,
      diagnostic: formatted.diagnostic,
    });
    await failedEnable;

    expect(cspStatusEl.dataset.state).toBe('error');
    expect(cspStatusEl.textContent).toContain('Content-Security-Policy');
    expect(cspDiagEl.hidden).toBe(false);
    expect(cspDiagEl.dataset.code).toBe('network-fetch-failed');
    expect(cspDiagEl.dataset.severity).toBe('error');
    expect(cspDiagEl.textContent).toContain('huggingface.co');

    cspControls.dispose();
    controls.dispose();
  });
});

describe('SessionInsightPanel provenance badges and mount invariants', () => {
  it('formats provenance labels unambiguously without claiming AI for heuristic insights', () => {
    expect(formatInsightSourceLabel('heuristic')).toBe('Deterministic Heuristic');
    expect(formatInsightSourceLabel('heuristic')).not.toMatch(/\b(AI|LLM)\b/i);
    expect(formatInsightSourceLabel('local-llm-webgpu')).toBe(
      'On-Device LLM (WebGPU)',
    );
    expect(formatInsightSourceLabel('local-llm-wasm')).toBe(
      'On-Device LLM (WASM)',
    );
  });

  it('never triggers enableLocalAI or fetch on mount and reflects source on provenance badge including LLM-to-heuristic fallback', async () => {
    const doc = createMockDoc();
    const container = new MockElement('div');
    const fetchSpy = vi.fn();
    vi.stubGlobal('fetch', fetchSpy);

    const worker = new MockWorker();
    const workerFactory = vi.fn(() => worker);
    const client = new LocalAiClient({ workerFactory });
    const enableSpy = vi.spyOn(client, 'enableLocalAI');

    const panel = createSessionInsightPanel(container as unknown as HTMLElement, {
      client,
      doc,
      initialSession: SAMPLE_SESSION,
    });

    await vi.waitFor(() => {
      expect(panel.getInsight()?.source).toBe('heuristic');
    });

    expect(enableSpy).not.toHaveBeenCalled();
    expect(workerFactory).not.toHaveBeenCalled();
    expect(fetchSpy).not.toHaveBeenCalled();

    const root = panel.root as unknown as MockElement;
    const badgeEl = root.findAll((el) =>
      el.classList.contains('ai-provenance-badge'),
    )[0]!;

    expect(badgeEl.textContent).toBe('Deterministic Heuristic');
    expect(badgeEl.dataset.source).toBe('heuristic');

    // Opt in with WebGPU -> badge upgrades to On-Device LLM (WebGPU)
    const enablePromise = client.enableLocalAI();
    const initReq = worker.posted[0]!;
    worker.emit({
      type: 'init_result',
      requestId: initReq.requestId!,
      ok: true,
      backend: 'webgpu',
    });
    await enablePromise;

    await vi.waitFor(() => {
      expect(worker.posted.some((m) => m.type === 'infer')).toBe(true);
    });
    const firstInfer = worker.posted.find((m) => m.type === 'infer')!;
    worker.emit({
      type: 'infer_result',
      requestId: firstInfer.requestId!,
      fallbackUsed: false,
      insight: {
        category: 'HNDL-Exposed Legacy TLS',
        explanation:
          'Classical TLSv1.2 detected on api.example.com. Upgrade to TLS 1.3 with hybrid ML-KEM.',
        source: 'local-llm-webgpu',
        filterChip: {
          label: 'Filter Legacy TLS',
          filterExpr: 'tls.posture == classical',
        },
      },
    });

    await vi.waitFor(() => {
      expect(badgeEl.textContent).toBe('On-Device LLM (WebGPU)');
    });
    expect(badgeEl.dataset.source).toBe('local-llm-webgpu');

    // Simulate LLM-to-heuristic fallback on next session inference
    const fallbackPromise = panel.setSession({
      ...SAMPLE_SESSION,
      sessionId: 'sess-ui-fallback',
    });
    await vi.waitFor(() => {
      expect(worker.posted.filter((m) => m.type === 'infer')).toHaveLength(2);
    });
    const secondInfer = worker.posted.filter((m) => m.type === 'infer')[1]!;
    worker.emit({
      type: 'infer_result',
      requestId: secondInfer.requestId!,
      fallbackUsed: true,
      error: 'Inference timeout',
      insight: {
        category: 'HNDL-Exposed Legacy TLS',
        explanation: 'Fallback deterministic classification.',
        source: 'heuristic',
        filterChip: {
          label: 'Filter Legacy TLS',
          filterExpr: 'tls.posture == classical',
        },
      },
    });
    await fallbackPromise;

    expect(badgeEl.textContent).toBe('Deterministic Heuristic');
    expect(badgeEl.dataset.source).toBe('heuristic');

    // Explicit WASM insight also updates badge and data-source accurately
    panel.setInsight({
      category: 'HNDL-Exposed Legacy TLS',
      explanation: 'WASM model classification.',
      source: 'local-llm-wasm',
      filterChip: {
        label: 'Filter Legacy TLS',
        filterExpr: 'tls.posture == classical',
      },
    });
    expect(badgeEl.textContent).toBe('On-Device LLM (WASM)');
    expect(badgeEl.dataset.source).toBe('local-llm-wasm');

    panel.dispose();
  });
});
