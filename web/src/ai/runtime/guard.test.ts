import { describe, expect, it, vi } from 'vitest';
import {
  buildSessionSummary,
  classifySessionHeuristic,
  type SessionSummary,
} from '../classifier/index.ts';
import {
  buildSessionPromptMessages,
  createLocalAiWorkerHandler,
  hasGroundedExplanation,
  hasRepetitionLoop,
  LocalAiClient,
  parseModelInsightResponse,
  type CaptureSummary,
  type LocalAiWorkerLike,
  type LocalAiWorkerRequest,
  type LocalAiWorkerResponse,
  type TransformersModuleLike,
} from './index.ts';

function makeCleanPqcSummary(
  overrides: Partial<SessionSummary> = {},
): SessionSummary {
  return {
    ...buildSessionSummary({
      sessionId: 'sess-clean-pqc',
      protocol: 'tls',
      srcPort: 54321,
      dstPort: 443,
      tls: {
        version: 'TLS 1.3',
        posture: 'hybrid',
        pqcKeyExchange: 'X25519MLKEM768',
        sni: 'pqc.example.com',
        alpn: 'h2',
        ja4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
      },
      asn: 'AS13335',
      asnOrg: 'Cloudflare',
      packetCount: 14,
      byteCount: 3200,
      hasRetransmit: false,
      hasReset: false,
      anomalyFlags: [],
    }),
    ...overrides,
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
    opts?: {
      max_new_tokens?: number;
      repetition_penalty?: number;
      no_repeat_ngram_size?: number;
    },
  ) => Promise<unknown>,
): MockWorker {
  const handler = createLocalAiWorkerHandler(
    (msg) => {
      worker.onmessage?.({
        data: msg,
      } as MessageEvent<LocalAiWorkerResponse>);
    },
    {
      loadTransformers: async () =>
        ({
          pipeline: async () => generateFn,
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
  const worker = new MockWorker(handler);
  return worker;
}

describe('SmolLM2-135M anti-loop decoding & repetition guard', () => {
  it('passes repetition_penalty: 1.25 and no_repeat_ngram_size: 3 in both handleInfer and handleAsk', async () => {
    const summary = makeCleanPqcSummary();
    const seenOpts: Array<{
      repetition_penalty?: number;
      no_repeat_ngram_size?: number;
    }> = [];

    const worker = createReadyWorker(async (_msgs, opts) => {
      seenOpts.push({
        repetition_penalty: opts?.repetition_penalty,
        no_repeat_ngram_size: opts?.no_repeat_ngram_size,
      });
      return [
        {
          generated_text:
            'TLS 1.3 traffic to pqc.example.com uses hybrid X25519MLKEM768 across 14 packets. No anomalies were observed.',
        },
      ];
    });

    const client = new LocalAiClient({ workerFactory: () => worker });
    await client.enableLocalAI();

    const inferRes = await client.explainSession(summary);
    expect(inferRes.source).toBe('local-llm-webgpu');

    const askRes = await client.askSession('Is this session safe?', summary);
    expect(askRes.source).toBe('local-llm-webgpu');
    expect(askRes.fallbackUsed).toBe(false);

    expect(seenOpts).toEqual([
      { repetition_penalty: 1.25, no_repeat_ngram_size: 3 },
      { repetition_penalty: 1.25, no_repeat_ngram_size: 3 },
    ]);
  });

  it('hasRepetitionLoop rejects repeated 3-word n-grams (>= 3) and repeated clauses (>= 2) while allowing concise 2-sentence briefs', () => {
    expect(
      hasRepetitionLoop(
        'The session to pqc.example.com uses hybrid X25519MLKEM768. The session to pqc.example.com is clean.',
      ),
    ).toBe(false);

    // Repeated 3-word n-gram >= 3 times without sentence breaks
    expect(
      hasRepetitionLoop(
        'Session uses TLS 1.3 and hybrid key exchange and hybrid key exchange and hybrid key exchange over port 443',
      ),
    ).toBe(true);

    // Repeated clause loop (e.g. "- PQC-safe: TLS 1.3, ..." bullet loop)
    expect(
      hasRepetitionLoop(
        '- PQC-safe: TLS 1.3, hybrid X25519MLKEM768 to pqc.example.com.\n- PQC-safe: TLS 1.3, hybrid X25519MLKEM768 to pqc.example.com.',
      ),
    ).toBe(true);
    expect(
      hasRepetitionLoop(
        '- PQC-safe: TLS 1.3, hybrid X25519MLKEM768 - PQC-safe: TLS 1.3, hybrid X25519MLKEM768',
      ),
    ).toBe(true);
  });

  it('rejects repetition loops in both plain-text and structured JSON branches of parseModelInsightResponse', () => {
    const summary = makeCleanPqcSummary();
    const loopedProse =
      '- PQC-safe: TLS 1.3, hybrid X25519MLKEM768 to pqc.example.com.\n- PQC-safe: TLS 1.3, hybrid X25519MLKEM768 to pqc.example.com.';
    expect(parseModelInsightResponse(loopedProse, summary, 'webgpu')).toBeNull();

    const loopedJson = JSON.stringify({
      category: 'PQC-Secured API',
      explanation: loopedProse,
      filterChip: { label: 'SNI', filterExpr: 'tls.sni == "pqc.example.com"' },
    });
    expect(parseModelInsightResponse(loopedJson, summary, 'webgpu')).toBeNull();
  });
});

describe('Anti-hallucination grounding & clean-session prompt framing', () => {
  it('rejects ungrounded compromise/threat claims on clean PQC/hybrid sessions and falls back to heuristic', async () => {
    const cleanSummary = makeCleanPqcSummary();

    expect(
      hasGroundedExplanation(
        'This TLS 1.3 connection to pqc.example.com is compromised and malicious.',
        cleanSummary,
      ),
    ).toBe(false);
    expect(
      hasGroundedExplanation(
        'Possible malware or backdoor activity on pqc.example.com.',
        cleanSummary,
      ),
    ).toBe(false);
    expect(
      parseModelInsightResponse(
        'The session to pqc.example.com appears compromised by malware.',
        cleanSummary,
        'wasm',
      ),
    ).toBeNull();

    // Legacy or anomalous sessions are allowed to mention threat/compromise terms if grounded.
    const legacySummary = makeCleanPqcSummary({
      tlsPosture: 'legacy',
      pqcKeyExchange: undefined,
    });
    expect(
      hasGroundedExplanation(
        'Legacy TLS session to pqc.example.com could be compromised.',
        legacySummary,
      ),
    ).toBe(true);

    // Verify handleAsk falls back cleanly when model hallucinates compromise on clean PQC session.
    const worker = createReadyWorker(async () => [
      {
        generated_text:
          'This pqc.example.com session is compromised and shows malicious traffic.',
      },
    ]);
    const client = new LocalAiClient({ workerFactory: () => worker });
    await client.enableLocalAI();

    const askRes = await client.askSession('Is this safe?', cleanSummary);
    expect(askRes.source).toBe('heuristic');
    expect(askRes.fallbackUsed).toBe(true);
    expect(askRes.answer).toContain(
      classifySessionHeuristic(cleanSummary).category,
    );
  });

  it('rejects generic "tls"-only responses when specific observed identifiers are present', () => {
    const summary = makeCleanPqcSummary();
    const capture: CaptureSummary = {
      totalPackets: 40,
      totalBytes: 12_000,
      sessionCount: 3,
      topSni: ['pqc.example.com'],
    };

    // Generic protocol/posture token alone must fail when specific identifiers exist.
    expect(
      hasGroundedExplanation(
        'This TLS hybrid session looks normal.',
        summary,
        capture,
      ),
    ).toBe(false);

    // Referencing a specific observed identifier passes.
    expect(
      hasGroundedExplanation(
        'This TLS session to pqc.example.com uses X25519MLKEM768.',
        summary,
        capture,
      ),
    ).toBe(true);
    expect(
      hasGroundedExplanation(
        'Traffic on port 443 transferred 14 packets.',
        summary,
        capture,
      ),
    ).toBe(true);
  });

  it('buildSessionPromptMessages explicitly communicates clean/quantum-safe status when anomalyFlags is empty', () => {
    const cleanPqc = makeCleanPqcSummary({ anomalyFlags: [] });
    const pqcMessages = buildSessionPromptMessages(cleanPqc);
    expect(pqcMessages[0]?.content).toContain('2 short factual');
    expect(pqcMessages[0]?.content).toContain('do not invent attacks');
    expect(pqcMessages[1]?.content).toContain(
      '- Status: clean, quantum-safe TLS posture',
    );

    const cleanClassical = makeCleanPqcSummary({
      tlsPosture: 'classical',
      pqcKeyExchange: undefined,
      anomalyFlags: [],
    });
    const classicalMessages = buildSessionPromptMessages(cleanClassical);
    expect(classicalMessages[1]?.content).toContain(
      '- Status: clean, no anomalies observed',
    );
  });
});
