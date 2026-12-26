import { describe, expect, it } from 'vitest';
import { parseFilter } from '../../filter/index.ts';
import {
  buildSessionSummary,
  classifySessionHeuristic,
  SESSION_CATEGORIES,
  type SessionCategory,
  type SessionSummaryInput,
} from './index.ts';

function countSentences(text: string): number {
  const normalized = text.trim();
  if (!normalized.endsWith('.')) {
    return 0;
  }
  // Split on ". " followed by an uppercase letter (ignoring dots inside hostnames/versions).
  const parts = normalized.split(/\.\s+(?=[A-Z])/);
  return parts.length;
}

describe('buildSessionSummary', () => {
  it('extracts allowlisted metadata and normalizes strings and ports', () => {
    const summary = buildSessionSummary({
      sessionId: '  sess-42\n\t',
      protocol: ' TLS ',
      clientEndpoint: '192.168.1.10:54321',
      serverEndpoint: '[2001:db8::1]:443',
      tls: {
        version: 'TLS 1.3',
        posture: 'hybrid',
        pqcKeyExchange: 'X25519MLKEM768',
        sni: 'API.Example.COM',
        alpn: 'H2',
        ja4: 't13d1516h2_8daaf615',
      },
      asnDst: 'as13335',
      asnOrgDst: 'Cloudflare, Inc.',
      packetCount: 18.9,
      byteCount: 4096,
      hasRetransmit: false,
      hasReset: false,
      anomalyFlags: ['  Slow_Handshake ', 'slow_handshake', 'TLS_ALPN'],
    });

    expect(summary).toEqual({
      sessionId: 'sess-42',
      protocol: 'tls',
      srcPort: 54321,
      dstPort: 443,
      sni: 'api.example.com',
      alpn: 'h2',
      tlsVersion: 'TLS 1.3',
      tlsPosture: 'hybrid',
      pqcKeyExchange: 'X25519MLKEM768',
      ja4: 't13d1516h2_8daaf615',
      asn: 'AS13335',
      asnOrg: 'Cloudflare, Inc.',
      packetCount: 18,
      byteCount: 4096,
      hasRetransmit: false,
      hasReset: false,
      anomalyFlags: ['slow_handshake', 'tls_alpn'],
    });
  });

  it('strips raw binary payloads, hex dumps, IPs, and extra non-allowlisted fields', () => {
    const rawBytes = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);
    const rawBuffer = rawBytes.buffer;
    const input = {
      sessionId: 'sess-leak-check',
      protocol: 'tls',
      srcPort: 51000,
      dstPort: 443,
      ipSrc: '10.0.0.5',
      ipDst: '93.184.216.34',
      bytes: rawBytes,
      rawBuffer,
      hexDump: '00000000  de ad be ef  |....|',
      turns: [{ direction: 'c2s', payload: rawBytes }],
      extraSecret: 'sensitive-bearer-value',
      sni: rawBytes as unknown as string,
      ja4: rawBuffer as unknown as string,
      packetCount: -5,
      byteCount: Number.NaN,
    } as unknown as SessionSummaryInput;

    const summary = buildSessionSummary(input);
    const json = JSON.stringify(summary);

    expect(summary.sni).toBeUndefined();
    expect(summary.ja4).toBeUndefined();
    expect(summary.packetCount).toBe(0);
    expect(summary.byteCount).toBe(0);
    expect(Object.keys(summary)).not.toContain('bytes');
    expect(Object.keys(summary)).not.toContain('rawBuffer');
    expect(Object.keys(summary)).not.toContain('hexDump');
    expect(Object.keys(summary)).not.toContain('turns');
    expect(Object.keys(summary)).not.toContain('ipSrc');
    expect(Object.keys(summary)).not.toContain('ipDst');
    expect(Object.keys(summary)).not.toContain('extraSecret');
    expect(json).not.toContain('00000000  de ad be ef  |....|');
    expect(json).not.toContain('de ad be ef');
    expect(json).not.toContain('sensitive-bearer-value');
    expect(json).not.toContain('10.0.0.5');
    expect(json).not.toContain('93.184.216.34');
    expect(JSON.parse(json)).toEqual(summary);
  });

  it('truncates oversized strings and bounds port/flag inputs', () => {
    const longHost = `${'a'.repeat(150)}.example.com`;
    const manyFlags = Array.from({ length: 20 }, (_, i) => `flag_${i}`);
    const summary = buildSessionSummary({
      sessionId: 'x'.repeat(100),
      protocol: 'tls',
      srcPort: 70000,
      dstPort: -1,
      sni: longHost,
      anomalyFlags: manyFlags,
    });

    expect(summary.sessionId).toHaveLength(64);
    expect(summary.sni).toHaveLength(128);
    expect(summary.srcPort).toBeUndefined();
    expect(summary.dstPort).toBeUndefined();
    expect(summary.anomalyFlags).toHaveLength(12);
  });

  it('normalizes optional retransmitCount, resetCount, and nxdomainCount strictly', () => {
    const withCounts = buildSessionSummary({
      sessionId: 'sess-counts',
      protocol: 'tcp',
      retransmitCount: 4.8,
      resetCount: 0,
      nxdomainCount: 2,
    });
    expect(withCounts.retransmitCount).toBe(4);
    expect(withCounts.resetCount).toBe(0);
    expect(withCounts.nxdomainCount).toBe(2);
    expect(withCounts.hasRetransmit).toBe(true);
    expect(withCounts.hasReset).toBe(false);

    const invalidCounts = buildSessionSummary({
      sessionId: 'sess-invalid-counts',
      protocol: 'tcp',
      retransmitCount: -3,
      resetCount: Number.NaN,
      nxdomainCount: '5' as unknown as number,
    });
    expect(invalidCounts.retransmitCount).toBeUndefined();
    expect(invalidCounts.resetCount).toBeUndefined();
    expect(invalidCounts.nxdomainCount).toBeUndefined();
    expect(Object.keys(invalidCounts)).not.toContain('retransmitCount');
  });
});

describe('classifySessionHeuristic', () => {
  const cases: ReadonlyArray<{
    name: string;
    input: SessionSummaryInput;
    expectedCategory: SessionCategory;
  }> = [
    {
      name: 'PQC-Secured API',
      input: {
        sessionId: 's-pqc',
        protocol: 'tls',
        dstPort: 443,
        tlsPosture: 'pqc',
        pqcKeyExchange: 'X25519MLKEM768',
        sni: 'api.pqc.example',
        packetCount: 14,
        byteCount: 3200,
      },
      expectedCategory: 'PQC-Secured API',
    },
    {
      name: 'HNDL-Exposed Legacy TLS',
      input: {
        sessionId: 's-legacy',
        protocol: 'tls',
        dstPort: 443,
        tlsPosture: 'classical',
        tlsVersion: 'TLS 1.2',
        sni: 'legacy.example.com',
        packetCount: 22,
        byteCount: 6400,
      },
      expectedCategory: 'HNDL-Exposed Legacy TLS',
    },
    {
      name: 'QUIC Media/Web',
      input: {
        sessionId: 's-quic',
        protocol: 'quic',
        dstPort: 443,
        alpn: 'h3',
        sni: 'cdn.media.example',
        packetCount: 120,
        byteCount: 98000,
      },
      expectedCategory: 'QUIC Media/Web',
    },
    {
      name: 'Suspicious DNS / High Entropy (DGA label)',
      input: {
        sessionId: 's-dns-dga',
        protocol: 'dns',
        dstPort: 53,
        dnsQname: 'a9f8d7c6b5e4f3a29182736455667788.c2.example',
        dnsRcode: 'NOERROR',
        packetCount: 2,
        byteCount: 180,
      },
      expectedCategory: 'Suspicious DNS / High Entropy',
    },
    {
      name: 'Suspicious DNS / High Entropy (NXDOMAIN)',
      input: {
        sessionId: 's-dns-nx',
        protocol: 'dns',
        dstPort: 53,
        dnsQname: 'missing.internal.example',
        dnsRcode: 'NXDOMAIN',
        packetCount: 2,
        byteCount: 150,
      },
      expectedCategory: 'Suspicious DNS / High Entropy',
    },
    {
      name: 'Retransmit / Reset Anomaly',
      input: {
        sessionId: 's-rst',
        protocol: 'tcp',
        dstPort: 443,
        hasRetransmit: true,
        hasReset: true,
        packetCount: 9,
        byteCount: 900,
      },
      expectedCategory: 'Retransmit / Reset Anomaly',
    },
    {
      name: 'Local Control Plane',
      input: {
        sessionId: 's-local',
        protocol: 'udp',
        dstPort: 5353,
        asn: 'RFC1918',
        packetCount: 6,
        byteCount: 720,
      },
      expectedCategory: 'Local Control Plane',
    },
    {
      name: 'Encrypted Web/API',
      input: {
        sessionId: 's-enc',
        protocol: 'tls',
        dstPort: 443,
        tlsPosture: 'unknown',
        sni: 'app.example.org',
        packetCount: 30,
        byteCount: 12000,
      },
      expectedCategory: 'Encrypted Web/API',
    },
    {
      name: 'Unclassified Flow',
      input: {
        sessionId: 's-other',
        protocol: 'udp',
        dstPort: 9000,
        packetCount: 4,
        byteCount: 512,
      },
      expectedCategory: 'Unclassified Flow',
    },
  ];

  it('classifies all 8 categories deterministically with 2-sentence explanations and valid filter chips', () => {
    const seenCategories = new Set<SessionCategory>();

    for (const tc of cases) {
      const summary = buildSessionSummary(tc.input);
      const first = classifySessionHeuristic(summary);
      const second = classifySessionHeuristic(summary);

      expect(first).toEqual(second);
      expect(first.category).toBe(tc.expectedCategory);
      expect(first.source).toBe('heuristic');
      expect(countSentences(first.explanation)).toBe(2);
      expect(first.filterChip.label.length).toBeGreaterThan(0);

      const parsed = parseFilter(first.filterChip.filterExpr);
      expect(parsed.diagnostics).toEqual([]);

      seenCategories.add(first.category);
    }

    expect(seenCategories.size).toBe(SESSION_CATEGORIES.length);
  });

  it('does not misclassify normal NOERROR DNS queries as suspicious', () => {
    const summary = buildSessionSummary({
      sessionId: 's-dns-ok',
      protocol: 'dns',
      dstPort: 53,
      dnsQname: 'api.example.com',
      dnsRcode: 'NOERROR',
      packetCount: 2,
      byteCount: 140,
    });
    const insight = classifySessionHeuristic(summary);

    expect(insight.category).toBe('Unclassified Flow');
    expect(insight.source).toBe('heuristic');
    expect(countSentences(insight.explanation)).toBe(2);
  });

  it('does not parse unbracketed IPv6 addresses as ports or misclassify them', () => {
    const bareIpv6 = buildSessionSummary({
      sessionId: 's-bare-ipv6',
      protocol: 'tcp',
      clientEndpoint: '::1',
      serverEndpoint: '2001:db8::443',
      packetCount: 4,
      byteCount: 256,
    });
    expect(bareIpv6.srcPort).toBeUndefined();
    expect(bareIpv6.dstPort).toBeUndefined();
    expect(classifySessionHeuristic(bareIpv6).category).toBe('Unclassified Flow');

    const bareMdnsLike = buildSessionSummary({
      sessionId: 's-bare-ipv6-5353',
      protocol: 'udp',
      clientEndpoint: 'fe80::1',
      serverEndpoint: 'ff02::5353',
      packetCount: 2,
      byteCount: 128,
    });
    expect(bareMdnsLike.srcPort).toBeUndefined();
    expect(bareMdnsLike.dstPort).toBeUndefined();
    expect(classifySessionHeuristic(bareMdnsLike).category).toBe('Unclassified Flow');

    const bracketed = buildSessionSummary({
      sessionId: 's-bracketed-ipv6',
      protocol: 'tcp',
      clientEndpoint: '[::1]:8080',
      serverEndpoint: '[2001:db8::443]:443',
    });
    expect(bracketed.srcPort).toBe(8080);
    expect(bracketed.dstPort).toBe(443);

    const malformed = buildSessionSummary({
      sessionId: 's-malformed-endpoint',
      protocol: 'tcp',
      clientEndpoint: '[2001:db8::1]',
      serverEndpoint: ':443',
    });
    expect(malformed.srcPort).toBeUndefined();
    expect(malformed.dstPort).toBeUndefined();
  });

  it('falls back to a safe DNS filter when dnsRcode contains non-token characters', () => {
    const unsafeSummary = buildSessionSummary({
      sessionId: 's-dns-unsafe-rcode',
      protocol: 'dns',
      dstPort: 53,
      dnsRcode: 'NXDOMAIN || proto == tcp',
      anomalyFlags: ['dns_tunneling'],
      packetCount: 3,
      byteCount: 300,
    });
    const unsafeInsight = classifySessionHeuristic(unsafeSummary);
    expect(unsafeInsight.category).toBe('Suspicious DNS / High Entropy');
    expect(unsafeInsight.filterChip.filterExpr).toBe('proto == dns');
    expect(parseFilter(unsafeInsight.filterChip.filterExpr).diagnostics).toEqual([]);

    const validSummary = buildSessionSummary({
      sessionId: 's-dns-valid-rcode',
      protocol: 'dns',
      dstPort: 53,
      dnsRcode: 'SERVFAIL',
      packetCount: 2,
      byteCount: 160,
    });
    const validInsight = classifySessionHeuristic(validSummary);
    expect(validInsight.category).toBe('Suspicious DNS / High Entropy');
    expect(validInsight.filterChip.filterExpr).toBe('dns.rcode == SERVFAIL');
    expect(parseFilter(validInsight.filterChip.filterExpr).diagnostics).toEqual([]);
  });

  it('cites concrete observed SessionSummary facts in every category explanation', () => {
    const factChecks: ReadonlyArray<{
      input: SessionSummaryInput;
      expectedCategory: SessionCategory;
      requiredFacts: readonly string[];
    }> = [
      {
        input: {
          sessionId: 'f-pqc',
          protocol: 'tls',
          dstPort: 443,
          tlsVersion: 'TLS 1.3',
          tlsPosture: 'hybrid',
          pqcKeyExchange: 'X25519MLKEM768',
          sni: 'api.pqc.example',
          alpn: 'h2',
          packetCount: 14,
          byteCount: 3200,
        },
        expectedCategory: 'PQC-Secured API',
        requiredFacts: ['api.pqc.example', 'X25519MLKEM768', '14 packets (3200 bytes)'],
      },
      {
        input: {
          sessionId: 'f-legacy',
          protocol: 'tls',
          dstPort: 443,
          tlsVersion: 'TLS 1.2',
          tlsPosture: 'classical',
          sni: 'legacy.example.com',
          packetCount: 22,
          byteCount: 6400,
        },
        expectedCategory: 'HNDL-Exposed Legacy TLS',
        requiredFacts: ['legacy.example.com', 'TLS 1.2', 'classical', '22 packets (6400 bytes)'],
      },
      {
        input: {
          sessionId: 'f-dns',
          protocol: 'dns',
          dstPort: 53,
          dnsQname: 'missing.internal.example',
          dnsRcode: 'NXDOMAIN',
          nxdomainCount: 5,
          packetCount: 10,
          byteCount: 750,
        },
        expectedCategory: 'Suspicious DNS / High Entropy',
        requiredFacts: ['missing.internal.example', 'NXDOMAIN', '5 NXDOMAIN responses'],
      },
      {
        input: {
          sessionId: 'f-retx',
          protocol: 'tcp',
          srcPort: 51234,
          dstPort: 443,
          retransmitCount: 7,
          resetCount: 2,
          packetCount: 19,
          byteCount: 1900,
        },
        expectedCategory: 'Retransmit / Reset Anomaly',
        requiredFacts: ['7 TCP retransmissions', '2 TCP resets', '51234->443', '19 packets (1900 bytes)'],
      },
      {
        input: {
          sessionId: 'f-quic',
          protocol: 'quic',
          dstPort: 443,
          alpn: 'h3',
          sni: 'cdn.media.example',
          asn: 'AS13335',
          packetCount: 120,
          byteCount: 98000,
        },
        expectedCategory: 'QUIC Media/Web',
        requiredFacts: ['cdn.media.example', 'h3', 'AS13335', '120 packets (98000 bytes)'],
      },
      {
        input: {
          sessionId: 'f-local',
          protocol: 'udp',
          dstPort: 5353,
          asn: 'RFC1918',
          packetCount: 6,
          byteCount: 720,
        },
        expectedCategory: 'Local Control Plane',
        requiredFacts: ['5353', 'RFC1918', '6 packets (720 bytes)'],
      },
      {
        input: {
          sessionId: 'f-enc',
          protocol: 'tls',
          dstPort: 443,
          sni: 'app.example.org',
          ja4: 't13d1516h2_8daaf615',
          packetCount: 30,
          byteCount: 12000,
        },
        expectedCategory: 'Encrypted Web/API',
        requiredFacts: ['app.example.org', 't13d1516h2_8daaf615', '30 packets (12000 bytes)'],
      },
      {
        input: {
          sessionId: 'f-unclassified',
          protocol: 'udp',
          dstPort: 9000,
          packetCount: 4,
          byteCount: 512,
        },
        expectedCategory: 'Unclassified Flow',
        requiredFacts: ['UDP', '9000', '4 packets (512 bytes)'],
      },
    ];

    for (const tc of factChecks) {
      const insight = classifySessionHeuristic(buildSessionSummary(tc.input));
      expect(insight.category).toBe(tc.expectedCategory);
      expect(countSentences(insight.explanation)).toBe(2);
      for (const fact of tc.requiredFacts) {
        expect(insight.explanation).toContain(fact);
      }
    }
  });
});
