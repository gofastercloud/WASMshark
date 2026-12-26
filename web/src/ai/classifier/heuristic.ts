import {
  escapeFilterString,
  PROTOCOL_VALUES,
  type ProtocolValue,
} from '../../filter/index.ts';
import type {
  FilterChipSpec,
  SessionCategory,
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

function formatPorts(summary: SessionSummary): string | undefined {
  if (summary.srcPort !== undefined && summary.dstPort !== undefined) {
    return `ports ${summary.srcPort}->${summary.dstPort}`;
  }
  if (summary.dstPort !== undefined) {
    return `port ${summary.dstPort}`;
  }
  if (summary.srcPort !== undefined) {
    return `source port ${summary.srcPort}`;
  }
  return undefined;
}

function formatAsn(summary: SessionSummary): string | undefined {
  if (summary.asn && summary.asnOrg) {
    return `${summary.asn} (${summary.asnOrg})`;
  }
  return summary.asn ?? summary.asnOrg;
}

function formatTlsMeta(summary: SessionSummary): string {
  const parts: string[] = [];
  if (summary.tlsVersion) {
    parts.push(summary.tlsVersion);
  }
  if (summary.alpn) {
    parts.push(`ALPN ${summary.alpn}`);
  }
  if (summary.ja4) {
    parts.push(`JA4 ${summary.ja4}`);
  }
  const ports = formatPorts(summary);
  if (ports) {
    parts.push(ports);
  }
  return parts.join(', ');
}

function hasRetransmitSignal(summary: SessionSummary): boolean {
  return (
    summary.hasRetransmit ||
    (summary.retransmitCount !== undefined && summary.retransmitCount > 0) ||
    hasAnyFlag(summary.anomalyFlags, new Set(['tcp_retransmit', 'retransmit']))
  );
}

function hasResetSignal(summary: SessionSummary): boolean {
  return (
    summary.hasReset ||
    (summary.resetCount !== undefined && summary.resetCount > 0) ||
    hasAnyFlag(summary.anomalyFlags, new Set(['tcp_rst', 'reset', 'rst']))
  );
}

function isDnsSession(summary: SessionSummary): boolean {
  return (
    summary.protocol === 'dns' ||
    summary.dstPort === 53 ||
    Boolean(summary.dnsQname) ||
    (summary.nxdomainCount !== undefined && summary.nxdomainCount > 0)
  );
}

function isQuicSession(summary: SessionSummary): boolean {
  return (
    summary.protocol === 'quic' ||
    summary.alpn === 'h3' ||
    summary.alpn === 'h3-29'
  );
}

function isEncryptedWebSession(summary: SessionSummary): boolean {
  return (
    summary.protocol === 'tls' ||
    summary.protocol === 'https' ||
    summary.dstPort === 443 ||
    summary.dstPort === 8443 ||
    Boolean(
      summary.sni ||
        summary.ja4 ||
        summary.alpn ||
        summary.tlsVersion ||
        summary.tlsPosture,
    )
  );
}

/**
 * Checks whether a classification category is consistent with the observed
 * facts in a {@link SessionSummary} (used to reject contradictory LLM outputs).
 */
export function isCategoryConsistentWithSummary(
  category: SessionCategory,
  summary: SessionSummary,
): boolean {
  switch (category) {
    case 'PQC-Secured API':
      return summary.tlsPosture === 'pqc' || summary.tlsPosture === 'hybrid';
    case 'HNDL-Exposed Legacy TLS':
      return (
        summary.tlsPosture === 'classical' ||
        summary.tlsPosture === 'legacy' ||
        isLegacyTlsVersion(summary.tlsVersion)
      );
    case 'Suspicious DNS / High Entropy':
      return isDnsSession(summary);
    case 'Retransmit / Reset Anomaly':
      return (
        hasRetransmitSignal(summary) ||
        hasResetSignal(summary) ||
        hasAnyFlag(summary.anomalyFlags, RETRANSMIT_RESET_FLAGS)
      );
    case 'QUIC Media/Web':
      return isQuicSession(summary);
    case 'Local Control Plane':
      return isLocalControlPlane(summary);
    case 'Encrypted Web/API':
      return isEncryptedWebSession(summary);
    case 'Unclassified Flow':
      return true;
  }
}

/**
 * Deterministic, zero-download heuristic classifier that maps a sanitized
 * {@link SessionSummary} to a structured {@link SessionInsight}.
 */
export function classifySessionHeuristic(
  summary: SessionSummary,
): SessionInsight {
  const ports = formatPorts(summary);
  const asnInfo = formatAsn(summary);

  // 1. Transport anomaly: TCP retransmissions or resets
  const retransmit = hasRetransmitSignal(summary);
  const reset = hasResetSignal(summary);
  if (
    retransmit ||
    reset ||
    hasAnyFlag(summary.anomalyFlags, RETRANSMIT_RESET_FLAGS)
  ) {
    const retxLabel =
      summary.retransmitCount !== undefined && summary.retransmitCount > 0
        ? `${summary.retransmitCount} TCP retransmissions`
        : 'TCP retransmissions';
    const rstLabel =
      summary.resetCount !== undefined && summary.resetCount > 0
        ? `${summary.resetCount} TCP resets`
        : 'TCP RST flags';
    const issueLabel =
      retransmit && reset
        ? `${retxLabel} and ${rstLabel}`
        : retransmit
          ? retxLabel
          : rstLabel;
    const filterChip: FilterChipSpec =
      retransmit && reset
        ? {
            label: 'Isolate Retransmit/RST',
            filterExpr: 'tcp.retransmit || tcp.flags.rst',
            description: 'Show sessions with retransmissions or TCP resets',
          }
        : retransmit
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

    const target = summary.sni ? ` to ${summary.sni}` : '';
    const location = [ports, asnInfo].filter(Boolean).join(' via ');
    return {
      category: 'Retransmit / Reset Anomaly',
      explanation: formatTwoSentences(
        `This ${summary.protocol.toUpperCase()} session${target} recorded ${issueLabel} across ${describeVolume(summary)}`,
        `Observed on ${location || `session ${summary.sessionId}`}${summary.tlsVersion ? ` (${summary.tlsVersion})` : ''}, indicating path packet loss or peer-initiated teardown`,
      ),
      source: 'heuristic',
      filterChip,
      confidence: 0.92,
    };
  }

  // 2. Suspicious DNS / High Entropy
  const isDns = isDnsSession(summary);
  const highEntropy = isHighEntropyDnsName(summary.dnsQname);
  const badRcode =
    (summary.dnsRcode !== undefined &&
      SUSPICIOUS_DNS_RCODES.has(summary.dnsRcode.toUpperCase())) ||
    (summary.nxdomainCount !== undefined && summary.nxdomainCount > 0);
  const dnsAnomalyFlag = hasAnyFlag(summary.anomalyFlags, DNS_ANOMALY_FLAGS);
  if (isDns && (highEntropy || badRcode || dnsAnomalyFlag)) {
    const nxDetail =
      summary.nxdomainCount !== undefined && summary.nxdomainCount > 0
        ? `${summary.nxdomainCount} NXDOMAIN responses`
        : undefined;
    const reason = highEntropy
      ? 'a high-entropy domain label'
      : (nxDetail ?? `DNS response code ${summary.dnsRcode ?? 'error'}`);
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

    const rcodeClause = summary.dnsRcode
      ? `rcode ${summary.dnsRcode}`
      : 'anomalous query entropy';
    const countClause = nxDetail ? ` (${nxDetail})` : '';
    return {
      category: 'Suspicious DNS / High Entropy',
      explanation: formatTwoSentences(
        `DNS session${summary.dnsQname ? ` for ${summary.dnsQname}` : ''} on ${ports ?? 'port 53'} showed ${reason} across ${describeVolume(summary)}`,
        `Observed ${rcodeClause}${countClause}${asnInfo ? ` via ${asnInfo}` : ''}, consistent with DGA, DNS tunneling, or resolver errors`,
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
    const meta = formatTlsMeta(summary);
    return {
      category: 'PQC-Secured API',
      explanation: formatTwoSentences(
        `This ${summary.tlsVersion ?? summary.protocol.toUpperCase()} session${target} negotiated ${summary.tlsPosture} post-quantum key exchange${kex} across ${describeVolume(summary)}`,
        `Observed ${meta || `tlsPosture=${summary.tlsPosture}`}${asnInfo ? ` via ${asnInfo}` : ''}, protecting traffic against harvest-now-decrypt-later collection`,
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
  if (isQuicSession(summary)) {
    const target = summary.sni ? ` to ${summary.sni}` : '';
    const alpnDetail = summary.alpn ? ` using ALPN ${summary.alpn}` : '';
    const meta = [ports, summary.tlsPosture ? `tlsPosture=${summary.tlsPosture}` : undefined, summary.ja4 ? `JA4 ${summary.ja4}` : undefined]
      .filter(Boolean)
      .join(', ');
    return {
      category: 'QUIC Media/Web',
      explanation: formatTwoSentences(
        `This QUIC session${target}${alpnDetail} transferred ${describeVolume(summary)}`,
        `Observed ${meta || `protocol ${summary.protocol}`}${asnInfo ? ` via ${asnInfo}` : ''}, matching multiplexed HTTP/3 media or web delivery`,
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
    const posture = summary.tlsPosture ?? 'classical';
    const meta = formatTlsMeta(summary);
    return {
      category: 'HNDL-Exposed Legacy TLS',
      explanation: formatTwoSentences(
        `This TLS session${target}${version} negotiated ${posture} key exchange without PQC across ${describeVolume(summary)}`,
        `Observed ${meta || `tlsPosture=${posture}`}${asnInfo ? ` via ${asnInfo}` : ''}, leaving recorded ciphertext exposed to harvest-now-decrypt-later attacks`,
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

    const reasons: string[] = [];
    if (summary.protocol === 'arp' || summary.protocol === 'icmp') {
      reasons.push(`protocol ${summary.protocol.toUpperCase()}`);
    }
    if (summary.asn && LOCAL_ASN_TAGS.has(summary.asn.toUpperCase())) {
      reasons.push(`ASN tag ${summary.asn}`);
    }
    if (
      (summary.dstPort !== undefined && CONTROL_PLANE_PORTS.has(summary.dstPort)) ||
      (summary.srcPort !== undefined && CONTROL_PLANE_PORTS.has(summary.srcPort))
    ) {
      reasons.push(ports ?? 'control-plane port');
    }

    return {
      category: 'Local Control Plane',
      explanation: formatTwoSentences(
        `This ${summary.protocol.toUpperCase()} flow on ${ports ?? `session ${summary.sessionId}`} transferred ${describeVolume(summary)}`,
        `Matched ${reasons.join(' and ')}${asnInfo && !reasons.some((r) => r.includes(summary.asn ?? '')) ? ` (${asnInfo})` : ''}, indicating local discovery or host control-plane traffic`,
      ),
      source: 'heuristic',
      filterChip,
      confidence: 0.85,
    };
  }

  // 7. Encrypted Web/API
  if (isEncryptedWebSession(summary)) {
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

    const meta = formatTlsMeta(summary);
    return {
      category: 'Encrypted Web/API',
      explanation: formatTwoSentences(
        `This encrypted ${summary.protocol.toUpperCase()} session${target} transferred ${describeVolume(summary)}`,
        `Observed ${meta || `protocol ${summary.protocol}`}${summary.tlsPosture ? ` with tlsPosture=${summary.tlsPosture}` : ' with incomplete PQC posture'}${asnInfo ? ` via ${asnInfo}` : ''}`,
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
      `This ${summary.protocol.toUpperCase()} flow on ${ports ?? `session ${summary.sessionId}`} transferred ${describeVolume(summary)}`,
      `No TLS, DNS, QUIC, or transport-anomaly signature matched protocol ${summary.protocol}${asnInfo ? ` (${asnInfo})` : ''}`,
    ),
    source: 'heuristic',
    filterChip: buildProtocolOrPortChip(summary),
    confidence: 0.5,
  };
}
