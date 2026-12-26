import { describe, expect, it } from 'vitest';
import {
  buildSessionSummary,
  classifySessionHeuristic,
  type SessionSummary,
} from '../classifier/index.ts';
import {
  buildSessionPromptMessages,
  hasGroundedExplanation,
  hasRepetitionLoop,
  LocalAiClient,
  parseModelInsightResponse,
  type CaptureSummary,
} from './index.ts';
import { createReadyWorker } from './test_helpers.ts';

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

describe('SmolLM2-135M anti-loop decoding & repetition guard', () => {
  it('passes repetition_penalty: 1.25 and no_repeat_ngram_size: 3 in both handleInfer and handleAsk', async () => {
    const summary = makeCleanPqcSummary();
    const seenOpts: Array<{
      repetition_penalty?: number;
      no_repeat_ngram_size?: number;
    }> = [];

    const { worker } = createReadyWorker(async (_msgs, opts) => {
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

    // Single-token repetition loops (9+ repeated tokens and shorter >= 4 consecutive runs)
    expect(hasRepetitionLoop('tls '.repeat(9).trim())).toBe(true);
    expect(hasRepetitionLoop('pqc pqc pqc pqc')).toBe(true);
    expect(
      hasRepetitionLoop('Session to pqc.example.com is safe safe safe safe.'),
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

    // Valid negative answers on clean sessions must be allowed when grounded.
    expect(
      hasGroundedExplanation(
        'This TLS 1.3 session to pqc.example.com is not compromised.',
        cleanSummary,
      ),
    ).toBe(true);
    expect(
      hasGroundedExplanation(
        'No evidence on pqc.example.com of malware, backdoor, or malicious activity.',
        cleanSummary,
      ),
    ).toBe(true);
    expect(
      hasGroundedExplanation(
        'The session to pqc.example.com is not clean; it is compromised.',
        cleanSummary,
      ),
    ).toBe(false);
    expect(
      hasGroundedExplanation(
        'The session to pqc.example.com is not clean, but it appears compromised.',
        cleanSummary,
      ),
    ).toBe(false);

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
    const { worker } = createReadyWorker(async () => [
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
