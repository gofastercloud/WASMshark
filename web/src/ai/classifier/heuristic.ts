import {
  escapeFilterString,
  PROTOCOL_VALUES,
  type ProtocolValue,
} from '../../filter/index.ts';
import type {
  FilterChipSpec,
  SessionInsight,
  SessionSummary,
} from './types.ts';

const PROTOCOL_SET: ReadonlySet<string> = new Set(PROTOCOL_VALUES);

const LOCAL_ASN_TAGS: ReadonlySet<string> = new Set([
  'RFC1918',
  'LOCAL',
  'LOOPBACK',
  'LINK-LOCAL',
  'LINK_LOCAL',
  'PRIVATE',
]);

const CONTROL_PLANE_PORTS: ReadonlySet<number> = new Set([
  67, 68, 123, 161, 162, 5353,
]);

const SUSPICIOUS_DNS_RCODES: ReadonlySet<string> = new Set([
  'NXDOMAIN',
  'SERVFAIL',
  'REFUSED',
  '3',
  '2',
  '5',
]);

const RETRANSMIT_RESET_FLAGS: ReadonlySet<string> = new Set([
  'tcp_retransmit',
  'tcp_rst',
  'retransmit',
  'reset',
  'rst',
]);

const DNS_ANOMALY_FLAGS: ReadonlySet<string> = new Set([
  'high_entropy_dns',
  'dns_tunneling',
  'dga',
  'nxdomain',
]);

const SAFE_DNS_RCODE_RE = /^[A-Za-z0-9_-]+$/;

function hasAnyFlag(
  flags: readonly string[],
  candidates: ReadonlySet<string>,
): boolean {
  for (const flag of flags) {
    if (candidates.has(flag.toLowerCase())) {
      return true;
    }
  }
  return false;
}

function shannonEntropy(input: string): number {
  if (input.length === 0) {
    return 0;
  }
  const counts = new Map<string, number>();
  for (const ch of input) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  const len = input.length;
  for (const count of counts.values()) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function isHighEntropyDnsName(qname: string | undefined): boolean {
  if (!qname) {
    return false;
  }
  const trimmed = qname.replace(/\.+$/, '');
  if (trimmed.length >= 60) {
    return true;
  }
  const labels = trimmed.split('.').filter((part) => part.length > 0);
  if (labels.length === 0) {
    return false;
  }
  const inspectLabels =
    labels.length >= 3 ? labels.slice(0, labels.length - 2) : [labels[0]!];
  for (const label of inspectLabels) {
    if (label.length >= 32) {
      return true;
    }
    if (label.length >= 16 && shannonEntropy(label) >= 3.5) {
      return true;
    }
  }
  return false;
}

function isLegacyTlsVersion(version: string | undefined): boolean {
  if (!version) {
    return false;
  }
  const upper = version.toUpperCase();
  return (
    upper.includes('1.0') ||
    upper.includes('1.1') ||
    upper.includes('1.2') ||
    upper.includes('SSL')
  );
}

function isLocalControlPlane(summary: SessionSummary): boolean {
  if (summary.protocol === 'arp' || summary.protocol === 'icmp') {
    return true;
  }
  if (summary.asn && LOCAL_ASN_TAGS.has(summary.asn.toUpperCase())) {
    return true;
  }
  if (
    (summary.dstPort !== undefined && CONTROL_PLANE_PORTS.has(summary.dstPort)) ||
    (summary.srcPort !== undefined && CONTROL_PLANE_PORTS.has(summary.srcPort))
  ) {
    return true;
  }
  return false;
}

function formatTwoSentences(first: string, second: string): string {
  const clean = (s: string): string => s.trim().replace(/[.!?]+$/, '');
  return `${clean(first)}. ${clean(second)}.`;
}

function buildProtocolOrPortChip(summary: SessionSummary): FilterChipSpec {
  if (PROTOCOL_SET.has(summary.protocol as ProtocolValue)) {
    return {
      label: `Isolate ${summary.protocol.toUpperCase()}`,
      filterExpr: `proto == ${summary.protocol}`,
      description: `Filter all ${summary.protocol.toUpperCase()} traffic`,
    };
  }
  if (summary.dstPort !== undefined) {
    return {
      label: `Isolate Port ${summary.dstPort}`,
      filterExpr: `port == ${summary.dstPort}`,
      description: `Filter traffic on port ${summary.dstPort}`,
    };
  }
  return {
    label: 'Isolate Session',
    filterExpr: `session == "${escapeFilterString(summary.sessionId)}"`,
    description: 'Filter this session by identifier',
  };
}

function describeVolume(summary: SessionSummary): string {
  return `${summary.packetCount} packets (${summary.byteCount} bytes)`;
}

/**
 * Deterministic, zero-download heuristic classifier that maps a sanitized
 * {@link SessionSummary} to a structured {@link SessionInsight}.
 */
export function classifySessionHeuristic(
  summary: SessionSummary,
): SessionInsight {
  // 1. Transport anomaly: TCP retransmissions or resets
  const hasRetransmitSignal =
    summary.hasRetransmit ||
    hasAnyFlag(summary.anomalyFlags, new Set(['tcp_retransmit', 'retransmit']));
  const hasResetSignal =
    summary.hasReset ||
    hasAnyFlag(summary.anomalyFlags, new Set(['tcp_rst', 'reset', 'rst']));
  if (
    hasRetransmitSignal ||
    hasResetSignal ||
    hasAnyFlag(summary.anomalyFlags, RETRANSMIT_RESET_FLAGS)
  ) {
    const issueLabel =
      hasRetransmitSignal && hasResetSignal
        ? 'TCP retransmissions and connection resets'
        : hasRetransmitSignal
          ? 'TCP packet retransmissions'
          : 'abrupt TCP connection resets';
    const filterChip: FilterChipSpec =
      hasRetransmitSignal && hasResetSignal
        ? {
            label: 'Isolate Retransmit/RST',
            filterExpr: 'tcp.retransmit || tcp.flags.rst',
            description: 'Show sessions with retransmissions or TCP resets',
          }
        : hasRetransmitSignal
          ? {
              label: 'Isolate Retransmits',
              filterExpr: 'tcp.retransmit',
              description: 'Show sessions with TCP retransmissions',
            }
          : {
              label: 'Isolate TCP Resets',
              filterExpr: 'tcp.flags.rst',
              description: 'Show sessions with TCP RST flags',
            };

    return {
      category: 'Retransmit / Reset Anomaly',
      explanation: formatTwoSentences(
        `This ${summary.protocol.toUpperCase()} session exhibited ${issueLabel} across ${describeVolume(summary)}`,
        'Check for packet loss, firewall intervention, or unstable upstream peers along this path',
      ),
      source: 'heuristic',
      filterChip,
      confidence: 0.92,
    };
  }

  // 2. Suspicious DNS / High Entropy
  const isDns = summary.protocol === 'dns' || summary.dstPort === 53 || Boolean(summary.dnsQname);
  const highEntropy = isHighEntropyDnsName(summary.dnsQname);
  const badRcode =
    summary.dnsRcode !== undefined &&
    SUSPICIOUS_DNS_RCODES.has(summary.dnsRcode.toUpperCase());
  const dnsAnomalyFlag = hasAnyFlag(summary.anomalyFlags, DNS_ANOMALY_FLAGS);
  if (isDns && (highEntropy || badRcode || dnsAnomalyFlag)) {
    const reason = highEntropy
      ? 'a high-entropy domain label consistent with tunneling or DGA activity'
      : `anomalous DNS response code ${summary.dnsRcode ?? 'error'}`;
    const filterChip: FilterChipSpec = summary.dnsQname
      ? {
          label: 'Isolate DNS Query',
          filterExpr: `dns.qname == "${escapeFilterString(summary.dnsQname)}"`,
          description: 'Filter sessions querying this domain name',
        }
      : summary.dnsRcode && SAFE_DNS_RCODE_RE.test(summary.dnsRcode)
        ? {
            label: `Isolate DNS ${summary.dnsRcode}`,
            filterExpr: `dns.rcode == ${summary.dnsRcode}`,
            description: 'Filter DNS sessions with this response code',
          }
        : {
            label: 'Isolate DNS Traffic',
            filterExpr: 'proto == dns',
            description: 'Filter all DNS sessions',
          };

    return {
      category: 'Suspicious DNS / High Entropy',
      explanation: formatTwoSentences(
        `This DNS session${summary.dnsQname ? ` for ${summary.dnsQname}` : ''} shows ${reason}`,
        'Inspect the queried domain and destination resolver for potential data exfiltration or misconfiguration',
      ),
      source: 'heuristic',
      filterChip,
      confidence: 0.88,
    };
  }

  // 3. PQC-Secured API
  if (summary.tlsPosture === 'pqc' || summary.tlsPosture === 'hybrid') {
    const target = summary.sni ? ` to ${summary.sni}` : '';
    const kex = summary.pqcKeyExchange
      ? ` using ${summary.pqcKeyExchange}`
      : ` with ${summary.tlsPosture} posture`;
    return {
      category: 'PQC-Secured API',
      explanation: formatTwoSentences(
        `This encrypted session${target} negotiated post-quantum key exchange${kex}`,
        'Traffic is protected against harvest-now-decrypt-later collection with no transport anomalies observed',
      ),
      source: 'heuristic',
      filterChip: {
        label: 'Isolate PQC TLS',
        filterExpr: 'tls.posture == pqc || tls.posture == hybrid',
        description: 'Filter sessions protected by PQC or hybrid key exchange',
      },
      confidence: 0.96,
    };
  }

  // 4. QUIC Media/Web
  if (
    summary.protocol === 'quic' ||
    summary.alpn === 'h3' ||
    summary.alpn === 'h3-29'
  ) {
    const target = summary.sni ? ` to ${summary.sni}` : '';
    return {
      category: 'QUIC Media/Web',
      explanation: formatTwoSentences(
        `This UDP-based QUIC flow${target} carries multiplexed HTTP/3 web or media traffic across ${describeVolume(summary)}`,
        'Review SNI and ASN attribution to confirm whether the endpoint is an expected CDN or media service',
      ),
      source: 'heuristic',
      filterChip: {
        label: 'Isolate QUIC Flows',
        filterExpr: 'proto == quic',
        description: 'Filter all QUIC sessions',
      },
      confidence: 0.9,
    };
  }

  // 5. HNDL-Exposed Legacy TLS
  if (
    summary.tlsPosture === 'classical' ||
    summary.tlsPosture === 'legacy' ||
    isLegacyTlsVersion(summary.tlsVersion)
  ) {
    const target = summary.sni ? ` to ${summary.sni}` : '';
    const version = summary.tlsVersion ? ` (${summary.tlsVersion})` : '';
    return {
      category: 'HNDL-Exposed Legacy TLS',
      explanation: formatTwoSentences(
        `This TLS session${target}${version} relies on classical key exchange without post-quantum protection`,
        'Recorded ciphertext remains vulnerable to future quantum decryption and should be prioritized for PQC migration',
      ),
      source: 'heuristic',
      filterChip: {
        label: 'Isolate Exposed TLS',
        filterExpr: 'tls.posture == classical || tls.posture == legacy',
        description: 'Filter classical and legacy TLS sessions',
      },
      confidence: 0.94,
    };
  }

  // 6. Local Control Plane
  if (isLocalControlPlane(summary)) {
    const isNumericAsn =
      summary.asn !== undefined && /^(?:AS)?\d+$/i.test(summary.asn);
    const filterChip: FilterChipSpec = isNumericAsn
      ? {
          label: `Isolate ${summary.asn}`,
          filterExpr: `asn == ${summary.asn}`,
          description: 'Filter sessions matching this ASN',
        }
      : buildProtocolOrPortChip(summary);

    return {
      category: 'Local Control Plane',
      explanation: formatTwoSentences(
        `This ${summary.protocol.toUpperCase()} flow operates on local or control-plane infrastructure across ${describeVolume(summary)}`,
        'Such traffic typically reflects internal service discovery, address resolution, or host management',
      ),
      source: 'heuristic',
      filterChip,
      confidence: 0.85,
    };
  }

  // 7. Encrypted Web/API
  if (
    summary.protocol === 'tls' ||
    summary.protocol === 'https' ||
    summary.dstPort === 443 ||
    summary.dstPort === 8443 ||
    Boolean(summary.sni || summary.ja4 || summary.alpn || summary.tlsVersion)
  ) {
    const target = summary.sni ? ` to ${summary.sni}` : '';
    const filterChip: FilterChipSpec = summary.sni
      ? {
          label: 'Isolate SNI',
          filterExpr: `tls.sni == "${escapeFilterString(summary.sni)}"`,
          description: 'Filter TLS sessions matching this SNI hostname',
        }
      : summary.ja4
        ? {
            label: 'Isolate JA4',
            filterExpr: `tls.ja4 == "${escapeFilterString(summary.ja4)}"`,
            description: 'Filter TLS sessions matching this JA4 fingerprint',
          }
        : {
            label: 'Isolate TLS Flows',
            filterExpr: 'proto == tls',
            description: 'Filter all TLS sessions',
          };

    return {
      category: 'Encrypted Web/API',
      explanation: formatTwoSentences(
        `This encrypted web or API session${target} transferred ${describeVolume(summary)}`,
        'TLS posture metadata is incomplete, so verify the negotiated cipher and certificate details if deeper inspection is needed',
      ),
      source: 'heuristic',
      filterChip,
      confidence: 0.8,
    };
  }

  // 8. Unclassified Flow
  return {
    category: 'Unclassified Flow',
    explanation: formatTwoSentences(
      `This ${summary.protocol.toUpperCase()} session transferred ${describeVolume(summary)} without matching a specialized security profile`,
      'Filter by protocol or port to inspect peer endpoints alongside adjacent capture flows',
    ),
    source: 'heuristic',
    filterChip: buildProtocolOrPortChip(summary),
    confidence: 0.5,
  };
}
