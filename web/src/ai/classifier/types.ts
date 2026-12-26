import type { TlsPostureValue } from '../../filter/index.ts';

/** Origin of a session classification insight. */
export type InsightSource =
  | 'heuristic'
  | 'local-llm-webgpu'
  | 'local-llm-wasm';

/** Canonical session classification categories. */
export const SESSION_CATEGORIES = [
  'PQC-Secured API',
  'HNDL-Exposed Legacy TLS',
  'QUIC Media/Web',
  'Suspicious DNS / High Entropy',
  'Retransmit / Reset Anomaly',
  'Local Control Plane',
  'Encrypted Web/API',
  'Unclassified Flow',
] as const;

/** Structured classification label assigned to a network session. */
export type SessionCategory = (typeof SESSION_CATEGORIES)[number];

/** One-click display-filter chip specification to isolate similar flows. */
export interface FilterChipSpec {
  readonly label: string;
  readonly filterExpr: string;
  readonly description?: string;
}

/**
 * Privacy-preserving, allowlist-only session metadata summary safe for
 * deterministic heuristics and local LLM prompts.
 */
export interface SessionSummary {
  readonly sessionId: string;
  readonly protocol: string;
  readonly srcPort?: number;
  readonly dstPort?: number;
  readonly sni?: string;
  readonly alpn?: string;
  readonly tlsVersion?: string;
  readonly tlsPosture?: TlsPostureValue;
  readonly pqcKeyExchange?: string;
  readonly ja4?: string;
  readonly asn?: string;
  readonly asnOrg?: string;
  readonly dnsQname?: string;
  readonly dnsRcode?: string;
  readonly packetCount: number;
  readonly byteCount: number;
  readonly hasRetransmit: boolean;
  readonly hasReset: boolean;
  readonly retransmitCount?: number;
  readonly resetCount?: number;
  readonly nxdomainCount?: number;
  readonly anomalyFlags: readonly string[];
}

/** Nested TLS metadata accepted by {@link buildSessionSummary}. */
export interface SessionSummaryTlsInput {
  readonly version?: string;
  readonly posture?: string;
  readonly pqcKeyExchange?: string;
  readonly sni?: string;
  readonly alpn?: string;
  readonly ja4?: string;
}

/** Nested DNS metadata accepted by {@link buildSessionSummary}. */
export interface SessionSummaryDnsInput {
  readonly qname?: string;
  readonly rcode?: string | number;
}

/**
 * Loose input shape accepted by {@link buildSessionSummary}.
 * Non-allowlisted properties and binary payloads are strictly stripped.
 */
export interface SessionSummaryInput {
  readonly sessionId?: string;
  readonly session?: string | number;
  readonly protocol?: string;
  readonly proto?: string;
  readonly srcPort?: number;
  readonly dstPort?: number;
  readonly clientEndpoint?: string;
  readonly serverEndpoint?: string;
  readonly sni?: string;
  readonly tlsSni?: string;
  readonly alpn?: string;
  readonly tlsVersion?: string;
  readonly tlsPosture?: string;
  readonly tlsPqc?: boolean;
  readonly pqcKeyExchange?: string;
  readonly ja4?: string;
  readonly tlsJa4?: string;
  readonly asn?: string;
  readonly asnDst?: string;
  readonly asnSrc?: string;
  readonly asnOrg?: string;
  readonly asnOrgDst?: string;
  readonly asnOrgSrc?: string;
  readonly dnsQname?: string;
  readonly dnsRcode?: string | number;
  readonly packetCount?: number;
  readonly byteCount?: number;
  readonly hasRetransmit?: boolean;
  readonly tcpRetransmit?: boolean;
  readonly hasReset?: boolean;
  readonly tcpFlagsRst?: boolean;
  readonly retransmitCount?: number;
  readonly resetCount?: number;
  readonly nxdomainCount?: number;
  readonly anomalyFlags?: readonly string[];
  readonly tls?: SessionSummaryTlsInput;
  readonly dns?: SessionSummaryDnsInput;
}

/** Structured classification and explanation for a single session. */
export interface SessionInsight {
  readonly category: SessionCategory;
  readonly explanation: string;
  readonly source: InsightSource;
  readonly filterChip: FilterChipSpec;
  readonly confidence?: number;
  readonly durationMs?: number;
  readonly fallbackReason?: string;
}
