import { afterEach, describe, expect, it, vi } from 'vitest';
import type { SessionSummary } from '../../ai/classifier/index.ts';
import {
  LocalAiClient,
  type CaptureSummary,
  type LocalAiWorkerLike,
  type LocalAiWorkerRequest,
  type LocalAiWorkerResponse,
} from '../../ai/runtime/index.ts';
import { createMockDoc, MockElement } from '../mockDom.ts';
import { createSessionInsightPanel } from './index.ts';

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
  sessionId: 'sess-analyst-ui-1',
  protocol: 'TLS',
  srcPort: 51422,
  dstPort: 443,
  sni: 'api.example.com',
  tlsVersion: 'TLSv1.2',
  tlsPosture: 'classical',
  packetCount: 16,
  byteCount: 3840,
  hasRetransmit: false,
  hasReset: false,
  anomalyFlags: [],
};

const SAMPLE_CAPTURE: CaptureSummary = {
  totalPackets: 48,
  totalBytes: 18400,
  sessionCount: 4,
  protocolCounts: { tls: 3, dns: 1 },
  postureCounts: { hybrid: 1, classical: 3 },
  topSni: ['api.example.com'],
};

function findByClass(root: MockElement, cls: string): MockElement {
  const found = root.findAll((el) => el.classList.contains(cls))[0];
  expect(found, `Expected element with class .${cls}`).toBeDefined();
  return found!;
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('SessionInsightPanel AI Analyst UX', () => {
  it('renders prominent provenance pill and latency badge when durationMs is present', async () => {
    const doc = createMockDoc();
    const container = new MockElement('div');
    const panel = createSessionInsightPanel(container as unknown as HTMLElement, {
      doc,
    });

    const root = panel.root as unknown as MockElement;
    const pill = findByClass(root, 'ai-analyst-pill');
    const latency = findByClass(root, 'ai-latency-badge');

    // Initial empty state
    expect(pill.textContent).toBe('Deterministic Heuristic');
    expect(pill.dataset.source).toBe('heuristic');
    expect(latency.hidden).toBe(true);

    // WebGPU insight with 2400ms latency
    panel.setInsight({
      category: 'HNDL-Exposed Legacy TLS',
      explanation: 'Classical TLS 1.2 without PQC key exchange.',
      source: 'local-llm-webgpu',
      durationMs: 2400,
      filterChip: {
        label: 'Filter Legacy TLS',
        filterExpr: 'tls.posture == classical',
      },
    });

    expect(pill.textContent).toBe('✨ On-Device AI (WebGPU)');
    expect(pill.dataset.source).toBe('local-llm-webgpu');
    expect(pill.classList.contains('ai-analyst-pill--local-llm-webgpu')).toBe(true);
    expect(latency.hidden).toBe(false);
    expect(latency.textContent).toBe('2.4s');

    // WASM insight with sub-second latency
    panel.setInsight({
      category: 'PQC-Secured API',
      explanation: 'Hybrid ML-KEM negotiated.',
      source: 'local-llm-wasm',
      durationMs: 450,
      filterChip: {
        label: 'Filter PQC',
        filterExpr: 'tls.posture == pqc',
      },
    });

    expect(pill.textContent).toBe('✨ On-Device AI (WASM)');
    expect(pill.dataset.source).toBe('local-llm-wasm');
    expect(latency.hidden).toBe(false);
    expect(latency.textContent).toBe('450ms');

    // Heuristic insight without durationMs hides latency
    await panel.setSession(SAMPLE_SESSION);
    expect(pill.textContent).toBe('Deterministic Heuristic');
    expect(pill.dataset.source).toBe('heuristic');
    expect(latency.hidden).toBe(true);

    panel.dispose();
  });

  it('shows live generating indicator during inference and renders fallback disclosure notice', async () => {
    const doc = createMockDoc();
    const container = new MockElement('div');
    const worker = new MockWorker();
    const client = new LocalAiClient({ workerFactory: () => worker });

    const panel = createSessionInsightPanel(container as unknown as HTMLElement, {
      client,
      doc,
    });

    const root = panel.root as unknown as MockElement;
    const generatingEl = findByClass(root, 'ai-generating-indicator');
    const fallbackEl = findByClass(root, 'ai-fallback-disclosure');

    const enablePromise = client.enableLocalAI();
    const initReq = worker.posted[0]!;
    worker.emit({
      type: 'init_result',
      requestId: initReq.requestId!,
      ok: true,
      backend: 'webgpu',
    });
    await enablePromise;

    const sessionPromise = panel.setSession(SAMPLE_SESSION);
    expect(generatingEl.hidden).toBe(false);
    expect(generatingEl.textContent).toContain('Generating on-device analysis…');
    expect(root.classList.contains('ai-insight-panel--loading')).toBe(true);

    const inferReq = worker.posted.find((m) => m.type === 'infer')!;
    worker.emit({
      type: 'infer_result',
      requestId: inferReq.requestId!,
      fallbackUsed: true,
      error: 'Local AI inference timed out after 30000ms.',
      durationMs: 30010,
      insight: {
        category: 'HNDL-Exposed Legacy TLS',
        explanation: 'Deterministic heuristic fallback explanation.',
        source: 'heuristic',
        filterChip: {
          label: 'Filter Legacy TLS',
          filterExpr: 'tls.posture == classical',
        },
      },
    });

    await sessionPromise;

    expect(generatingEl.hidden).toBe(true);
    expect(root.classList.contains('ai-insight-panel--loading')).toBe(false);
    expect(fallbackEl.hidden).toBe(false);
    expect(fallbackEl.textContent).toContain('Local AI inference timed out');

    // Clearing fallbackReason hides disclosure
    panel.setInsight({
      category: 'HNDL-Exposed Legacy TLS',
      explanation: 'Fresh AI insight.',
      source: 'local-llm-webgpu',
      durationMs: 1200,
      filterChip: {
        label: 'Filter Legacy TLS',
        filterExpr: 'tls.posture == classical',
      },
    });
    expect(fallbackEl.hidden).toBe(true);

    panel.dispose();
  });

  it('provides Enable On-Device AI and Re-analyse with AI shortcut buttons without auto-enabling on mount', async () => {
    const doc = createMockDoc();
    const container = new MockElement('div');
    const worker = new MockWorker();
    const client = new LocalAiClient({ workerFactory: () => worker });
    const enableSpy = vi.spyOn(client, 'enableLocalAI');
    const explainSpy = vi.spyOn(client, 'explainSession');

    const panel = createSessionInsightPanel(container as unknown as HTMLElement, {
      client,
      doc,
      initialSession: SAMPLE_SESSION,
    });

    await vi.waitFor(() => {
      expect(panel.getInsight()?.source).toBe('heuristic');
    });

    // Strict opt-in: mount never triggers enableLocalAI
    expect(enableSpy).not.toHaveBeenCalled();

    const root = panel.root as unknown as MockElement;
    const enableBtn = findByClass(root, 'ai-shortcut-enable-btn');
    const reanalyseBtn = findByClass(root, 'ai-shortcut-reanalyse-btn');

    expect(enableBtn.hidden).toBe(false);
    expect(enableBtn.textContent).toBe('Enable On-Device AI');
    expect(reanalyseBtn.hidden).toBe(true);

    // Explicit click triggers enableLocalAI
    enableBtn.click();
    expect(enableSpy).toHaveBeenCalledTimes(1);

    const initReq = worker.posted[0]!;
    worker.emit({
      type: 'init_result',
      requestId: initReq.requestId!,
      ok: true,
      backend: 'wasm',
    });

    await vi.waitFor(() => {
      expect(enableBtn.hidden).toBe(true);
      expect(reanalyseBtn.hidden).toBe(false);
    });

    // Complete initial auto-upgrade infer
    const firstInfer = worker.posted.find((m) => m.type === 'infer')!;
    worker.emit({
      type: 'infer_result',
      requestId: firstInfer.requestId!,
      fallbackUsed: false,
      durationMs: 1800,
      insight: {
        category: 'HNDL-Exposed Legacy TLS',
        explanation: 'Initial WASM insight.',
        source: 'local-llm-wasm',
        filterChip: {
          label: 'Filter Legacy TLS',
          filterExpr: 'tls.posture == classical',
        },
      },
    });

    await vi.waitFor(() => {
      expect(reanalyseBtn.disabled).toBe(false);
    });

    // Click Re-analyse with AI
    const callsBefore = explainSpy.mock.calls.length;
    reanalyseBtn.click();
    expect(explainSpy.mock.calls.length).toBe(callsBefore + 1);

    const inferReqs = worker.posted.filter((m) => m.type === 'infer');
    const secondInfer = inferReqs[inferReqs.length - 1]!;
    worker.emit({
      type: 'infer_result',
      requestId: secondInfer.requestId!,
      fallbackUsed: false,
      durationMs: 1500,
      insight: {
        category: 'HNDL-Exposed Legacy TLS',
        explanation: 'Re-analysed WASM insight.',
        source: 'local-llm-wasm',
        filterChip: {
          label: 'Filter Legacy TLS',
          filterExpr: 'tls.posture == classical',
        },
      },
    });

    await vi.waitFor(() => {
      expect(panel.getInsight()?.explanation).toBe('Re-analysed WASM insight.');
    });

    panel.dispose();
  });

  it('supports Ask On-Device AI input, 3 quick-prompt chips, sanitized CaptureSummary, and AI vs Fallback callout', async () => {
    const doc = createMockDoc();
    const container = new MockElement('div');
    const worker = new MockWorker();
    const client = new LocalAiClient({ workerFactory: () => worker });
    const askSpy = vi.spyOn(client, 'askSession');

    const unsafeCapture = {
      ...SAMPLE_CAPTURE,
      rawBytes: new Uint8Array([0xde, 0xad, 0xbe, 0xef]),
      secretPayload: 'should-be-stripped',
    } as unknown as CaptureSummary;

    const panel = createSessionInsightPanel(container as unknown as HTMLElement, {
      client,
      doc,
      captureSummary: unsafeCapture,
    });

    await panel.setSession(SAMPLE_SESSION);

    const root = panel.root as unknown as MockElement;
    const chips = root.findAll((el) => el.classList.contains('ai-ask-chip'));
    const askInput = findByClass(root, 'ai-ask-input');
    const askSubmit = findByClass(root, 'ai-ask-submit');
    const askResponse = findByClass(root, 'ai-ask-response');
    const askSourceBadge = findByClass(root, 'ai-ask-source-badge');
    const askAnswer = findByClass(root, 'ai-ask-answer');
    const askNote = findByClass(root, 'ai-ask-note');

    expect(chips.map((c) => c.textContent)).toEqual([
      'Explain this flow',
      'Is this PQC-safe / risky?',
      'What should I check next?',
    ]);
    expect(askResponse.hidden).toBe(true);

    // 1. Tap a quick-prompt chip while AI is idle -> Deterministic Fallback callout
    chips[1]!.click();
    await vi.waitFor(() => {
      expect(askResponse.hidden).toBe(false);
    });

    expect(askSpy).toHaveBeenCalledTimes(1);
    const [, passedSummary, passedCapture] = askSpy.mock.calls[0]!;
    expect(passedSummary.sessionId).toBe(SAMPLE_SESSION.sessionId);
    expect(passedCapture).toEqual(SAMPLE_CAPTURE);
    expect((passedCapture as unknown as Record<string, unknown>).rawBytes).toBeUndefined();
    expect((passedCapture as unknown as Record<string, unknown>).secretPayload).toBeUndefined();

    expect(askSourceBadge.textContent).toBe('Deterministic Fallback');
    expect(askSourceBadge.dataset.source).toBe('heuristic');
    expect(askResponse.classList.contains('ai-ask-response--fallback')).toBe(true);
    expect(askAnswer.textContent.length).toBeGreaterThan(10);
    expect(askNote.hidden).toBe(false);

    // 2. Enable local AI (WebGPU) and submit a custom question -> On-Device AI callout
    const enablePromise = client.enableLocalAI();
    worker.emit({
      type: 'init_result',
      requestId: worker.posted[0]!.requestId!,
      ok: true,
      backend: 'webgpu',
    });
    await enablePromise;

    // Resolve the automatic infer triggered by ready state
    const inferReq = worker.posted.find((m) => m.type === 'infer')!;
    worker.emit({
      type: 'infer_result',
      requestId: inferReq.requestId!,
      fallbackUsed: false,
      insight: {
        category: 'HNDL-Exposed Legacy TLS',
        explanation: 'WebGPU insight.',
        source: 'local-llm-webgpu',
        filterChip: {
          label: 'Filter Legacy TLS',
          filterExpr: 'tls.posture == classical',
        },
      },
    });

    askInput.value = 'Should we rotate certificates on api.example.com?';
    askSubmit.click();

    // Live loading state while ask is in flight
    expect(askResponse.classList.contains('ai-ask-response--loading')).toBe(true);
    expect(askSubmit.disabled).toBe(true);
    expect(askInput.disabled).toBe(true);

    const askReq = worker.posted.find((m) => m.type === 'ask')!;
    expect(askReq).toBeDefined();
    worker.emit({
      type: 'ask_result',
      requestId: askReq.requestId!,
      result: {
        answer:
          'Yes, prioritize migrating api.example.com to TLS 1.3 with hybrid X25519MLKEM768.',
        source: 'local-llm-webgpu',
        durationMs: 1350,
        fallbackUsed: false,
      },
    });

    await vi.waitFor(() => {
      expect(askSubmit.disabled).toBe(false);
    });

    expect(askSourceBadge.textContent).toBe('✨ On-Device AI (WebGPU)');
    expect(askSourceBadge.dataset.source).toBe('local-llm-webgpu');
    expect(askResponse.classList.contains('ai-ask-response--ai')).toBe(true);
    expect(askAnswer.textContent).toContain('X25519MLKEM768');
    expect(askNote.hidden).toBe(true);

    // Switching session clears previous Q&A response
    await panel.setSession(null);
    expect(askResponse.hidden).toBe(true);

    panel.dispose();
  });
});
