import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  buildSessionSummary,
  classifySessionHeuristic,
  type SessionSummary,
} from '../classifier/index.ts';
import {
  buildAskPromptMessages,
  buildSessionPromptMessages,
  createLocalAiWorkerHandler,
  DEFAULT_INFER_TIMEOUT_MS,
  hasGroundedExplanation,
  LocalAiClient,
  parseModelInsightResponse,
  sanitizeCaptureSummary,
  type CaptureSummary,
  type LocalAiWorkerLike,
  type LocalAiWorkerRequest,
  type LocalAiWorkerResponse,
  type TransformersModuleLike,
} from './index.ts';

function makePqcSummary(
  overrides: Partial<SessionSummary> = {},
): SessionSummary {
  return {
    ...buildSessionSummary({
      sessionId: 'sess-analyst-1',
      protocol: 'tls',
      srcPort: 51234,
      dstPort: 443,
      tls: {
        version: 'TLS 1.3',
        posture: 'hybrid',
        pqcKeyExchange: 'X25519MLKEM768',
        sni: 'api.example.com',
        alpn: 'h2',
        ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
      },
      asn: 'AS13335',
      asnOrg: 'Cloudflare',
      packetCount: 18,
      byteCount: 4096,
      hasRetransmit: true,
      retransmitCount: 2,
      hasReset: false,
      anomalyFlags: ['tcp_retransmit'],
    }),
    ...overrides,
  };
}

function makeCaptureSummary(): CaptureSummary {
  return {
    totalPackets: 120,
    totalBytes: 48_000,
    sessionCount: 6,
    protocolCounts: { tls: 4, dns: 2 },
    postureCounts: { hybrid: 2, classical: 2 },
    anomalyCounts: { retransmitSessions: 1 },
    topSni: ['api.example.com', 'legacy.example.org'],
    topAsns: ['AS13335'],
  };
}

class MockWorker implements LocalAiWorkerLike {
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

  terminate(): void {
    this.terminated = true;
  }
}

function createReadyWorker(
  generateFn: (
    messages: unknown,
    opts?: { max_new_tokens?: number },
  ) => Promise<unknown>,
  backend: 'webgpu' | 'wasm' = 'webgpu',
): {
  worker: MockWorker;
  responses: LocalAiWorkerResponse[];
} {
  const responses: LocalAiWorkerResponse[] = [];
  const handler = createLocalAiWorkerHandler(
    (msg) => {
      responses.push(msg);
      worker.onmessage?.({
        data: msg,
      } as MessageEvent<LocalAiWorkerResponse>);
    },
    {
      loadTransformers: async () =>
        ({
          pipeline: async () => generateFn,
        }) as unknown as TransformersModuleLike,
      getNavigator: () =>
        backend === 'webgpu'
          ? {
              gpu: {
                requestAdapter: async () => ({
                  features: new Set(['shader-f16']),
                  requestDevice: async () => ({ destroy: vi.fn() }),
                }),
              },
            }
          : undefined,
      isWasmSupported: () => true,
    },
  );
  const worker = new MockWorker(handler);
  return { worker, responses };
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('Plain-text SmolLM2-135M analyst prompt & protocol defaults', () => {
  it('raises DEFAULT_INFER_TIMEOUT_MS to 30_000 and builds allowlisted bullet prompts', () => {
    expect(DEFAULT_INFER_TIMEOUT_MS).toBe(30_000);

    const summary = makePqcSummary();
    const messages = buildSessionPromptMessages(summary);
    expect(messages).toHaveLength(2);
    expect(messages[0]?.role).toBe('system');
    expect(messages[0]?.content).toContain('2-3 sentence');
    expect(messages[0]?.content).toContain('Do not output JSON');

    const userPrompt = messages[1]?.content ?? '';
    expect(userPrompt).toContain('- Protocol: tls (ports 51234 -> 443)');
    expect(userPrompt).toContain('- SNI: api.example.com');
    expect(userPrompt).toContain(
      '- TLS: version TLS 1.3, posture hybrid, PQC kex X25519MLKEM768, ALPN h2',
    );
    expect(userPrompt).toContain('- JA4: t13d1516h2_8daaf6152771_e5627efa2ab1');
    expect(userPrompt).toContain('- ASN: AS13335 (Cloudflare)');
    expect(userPrompt).toContain('- Volume: 18 packets, 4096 bytes');
    expect(userPrompt).toContain('- Anomalies: 2 retransmits, tcp_retransmit');
  });

  it('parses plain-text prose, strips <think> and markdown boilerplate, caps at 500 chars, and uses heuristic category/filterChip', () => {
    const summary = makePqcSummary();
    const expectedHeuristic = classifySessionHeuristic(summary);

    const raw = [
      '<think>Let me analyze this TLS 1.3 session carefully...</think>',
      '```markdown',
      '**Security Analyst Brief:** This TLS 1.3 session to api.example.com negotiated hybrid X25519MLKEM768 key exchange with 2 TCP retransmits across 18 packets.',
      '```',
    ].join('\n');

    const insight = parseModelInsightResponse(raw, summary, 'webgpu');
    expect(insight).not.toBeNull();
    expect(insight?.category).toBe(expectedHeuristic.category);
    expect(insight?.filterChip).toEqual(expectedHeuristic.filterChip);
    expect(insight?.source).toBe('local-llm-webgpu');
    expect(insight?.explanation).not.toContain('<think>');
    expect(insight?.explanation).not.toContain('```');
    expect(insight?.explanation).not.toContain('**');
    expect(insight?.explanation).toContain('api.example.com');

    // Unclosed <think> block is stripped, and >500 char prose is capped.
    const longProse =
      '<think>reasoning' +
      '</think>' +
      `TLS 1.3 session to api.example.com observed. ${'detail '.repeat(100)}`;
    const capped = parseModelInsightResponse(longProse, summary, 'wasm');
    expect(capped).not.toBeNull();
    expect(capped?.source).toBe('local-llm-wasm');
    expect(capped?.explanation.length).toBeLessThanOrEqual(500);
  });

  it('rejects empty, malformed JSON fragments, prompt echoes, and ungrounded plain-text responses', () => {
    const summary = makePqcSummary();

    expect(parseModelInsightResponse('', summary, 'webgpu')).toBeNull();
    expect(
      parseModelInsightResponse('<think>only thinking</think>', summary, 'webgpu'),
    ).toBeNull();
    expect(
      parseModelInsightResponse(
        '{"category": "PQC-Secured API", "explanation": ',
        summary,
        'webgpu',
      ),
    ).toBeNull();
    expect(
      parseModelInsightResponse(
        'You are a concise network security analyst. Write a 2-3 sentence brief for api.example.com.',
        summary,
        'webgpu',
      ),
    ).toBeNull();
    expect(
      parseModelInsightResponse(
        'The connection looks completely normal and healthy with no issues observed.',
        summary,
        'webgpu',
      ),
    ).toBeNull();
    expect(
      hasGroundedExplanation('Generic traffic with no matching facts.', summary),
    ).toBe(false);
  });
});

describe('explainSession max_new_tokens, durationMs, and fallbackReason metadata', () => {
  it('invokes generator with max_new_tokens: 96 and attaches durationMs on plain-text success', async () => {
    const summary = makePqcSummary();
    let seenMaxTokens: number | undefined;
    const { worker, responses } = createReadyWorker(async (_msgs, opts) => {
      seenMaxTokens = opts?.max_new_tokens;
      return [
        {
          generated_text:
            'TLS 1.3 flow to api.example.com uses X25519MLKEM768 with 2 TCP retransmits.',
        },
      ];
    });

    const client = new LocalAiClient({ workerFactory: () => worker });
    await client.enableLocalAI();

    const insight = await client.explainSession(summary);
    expect(seenMaxTokens).toBe(96);
    expect(insight.source).toBe('local-llm-webgpu');
    expect(insight.category).toBe(classifySessionHeuristic(summary).category);
    expect(insight.durationMs).toEqual(expect.any(Number));
    expect(insight.durationMs).toBeGreaterThanOrEqual(0);
    expect(insight.fallbackReason).toBeUndefined();

    const inferRes = responses.find((r) => r.type === 'infer_result');
    expect(inferRes?.type === 'infer_result' && inferRes.durationMs).toEqual(
      expect.any(Number),
    );
  });

  it('attaches durationMs and fallbackReason on ungrounded output and client timeout', async () => {
    const summary = makePqcSummary();
    let mode: 'ungrounded' | 'hang' = 'ungrounded';
    const { worker } = createReadyWorker(async () => {
      if (mode === 'ungrounded') {
        return [{ generated_text: 'This traffic looks fine.' }];
      }
      return new Promise(() => {});
    });

    const client = new LocalAiClient({
      workerFactory: () => worker,
      inferTimeoutMs: 25,
    });
    await client.enableLocalAI();

    const fallbackInsight = await client.explainSession(summary);
    expect(fallbackInsight.source).toBe('heuristic');
    expect(fallbackInsight.durationMs).toEqual(expect.any(Number));
    expect(fallbackInsight.fallbackReason).toBeTruthy();

    mode = 'hang';
    const timeoutInsight = await client.explainSession(summary);
    expect(timeoutInsight.source).toBe('heuristic');
    expect(timeoutInsight.durationMs).toEqual(expect.any(Number));
    expect(timeoutInsight.fallbackReason).toContain('timed out');
  });
});

describe('Interactive askSession Q&A runtime', () => {
  it('strips non-allowlisted fields from CaptureSummary before entering prompts', () => {
    const summary = makePqcSummary();
    const dirtyCapture = {
      ...makeCaptureSummary(),
      rawBytes: new Uint8Array([0xde, 0xad, 0xbe, 0xef]),
      srcIp: '192.168.1.55',
      payload: 'SECRET_PAYLOAD',
    } as unknown as CaptureSummary;

    const sanitized = sanitizeCaptureSummary(dirtyCapture);
    expect(sanitized).toEqual(makeCaptureSummary());
    expect(JSON.stringify(sanitized)).not.toContain('192.168.1.55');
    expect(JSON.stringify(sanitized)).not.toContain('SECRET_PAYLOAD');

    const messages = buildAskPromptMessages(
      'Is this session quantum-safe?',
      summary,
      dirtyCapture,
    );
    const joined = messages.map((m) => m.content).join('\n');
    expect(joined).toContain('api.example.com');
    expect(joined).toContain('120 packets');
    expect(joined).not.toContain('192.168.1.55');
    expect(joined).not.toContain('SECRET_PAYLOAD');
  });

  it('returns a clearly labelled deterministic grounded answer immediately when idle', async () => {
    const workerFactory = vi.fn(() => {
      throw new Error('Should not spawn worker when idle');
    });
    const client = new LocalAiClient({ workerFactory });
    const summary = makePqcSummary();
    const capture = makeCaptureSummary();

    const result = await client.askSession(
      'What is the TLS posture across this capture?',
      summary,
      capture,
    );
    expect(workerFactory).not.toHaveBeenCalled();
    expect(result.source).toBe('heuristic');
    expect(result.fallbackUsed).toBe(true);
    expect(result.durationMs).toBe(0);
    expect(result.error).toContain('idle');
    expect(result.answer).toContain('api.example.com');
    expect(result.answer).toContain('6 sessions');
  });

  it('dispatches ask to worker when ready and falls back on ungrounded output or timeout', async () => {
    const summary = makePqcSummary();
    const capture = makeCaptureSummary();
    let mode: 'grounded' | 'ungrounded' | 'hang' = 'grounded';
    let seenMaxTokens: number | undefined;

    const { worker } = createReadyWorker(async (_msgs, opts) => {
      seenMaxTokens = opts?.max_new_tokens;
      if (mode === 'grounded') {
        return [
          {
            generated_text:
              '<think>checking facts</think>The api.example.com session uses hybrid X25519MLKEM768 across 18 packets, alongside 2 classical sessions in the 6-session capture.',
          },
        ];
      }
      if (mode === 'ungrounded') {
        return [{ generated_text: 'Everything looks totally fine!' }];
      }
      return new Promise(() => {});
    }, 'wasm');

    const client = new LocalAiClient({
      workerFactory: () => worker,
      inferTimeoutMs: 25,
    });
    await client.enableLocalAI();

    const okResult = await client.askSession(
      'Does this session use PQC?',
      summary,
      capture,
    );
    expect(seenMaxTokens).toBe(96);
    expect(okResult.source).toBe('local-llm-wasm');
    expect(okResult.fallbackUsed).toBe(false);
    expect(okResult.answer).not.toContain('<think>');
    expect(okResult.answer).toContain('X25519MLKEM768');
    expect(okResult.durationMs).toBeGreaterThanOrEqual(0);
    expect(client.getStatus().state).toBe('ready');

    mode = 'ungrounded';
    const ungroundedResult = await client.askSession(
      'Any anomalies?',
      summary,
      capture,
    );
    expect(ungroundedResult.source).toBe('heuristic');
    expect(ungroundedResult.fallbackUsed).toBe(true);
    expect(ungroundedResult.error).toContain('grounding');
    expect(ungroundedResult.answer).toContain('api.example.com');

    mode = 'hang';
    const timeoutResult = await client.askSession(
      'Any anomalies?',
      summary,
      capture,
    );
    expect(timeoutResult.source).toBe('heuristic');
    expect(timeoutResult.fallbackUsed).toBe(true);
    expect(timeoutResult.error).toContain('timed out');
    expect(client.getStatus().state).toBe('ready');
  });
});
