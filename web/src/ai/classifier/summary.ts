import { TLS_POSTURE_VALUES, type TlsPostureValue } from '../../filter/index.ts';
import type { SessionSummary, SessionSummaryInput } from './types.ts';

const MAX_SESSION_ID_LEN = 64;
const MAX_PROTOCOL_LEN = 16;
const MAX_HOST_LEN = 128;
const MAX_SHORT_META_LEN = 32;
const MAX_JA4_LEN = 64;
const MAX_ORG_LEN = 64;
const MAX_ANOMALY_FLAGS = 12;
const MAX_ANOMALY_FLAG_LEN = 32;

const TLS_POSTURE_SET: ReadonlySet<string> = new Set(TLS_POSTURE_VALUES);

function isBinaryLike(value: unknown): boolean {
  return (
    value instanceof ArrayBuffer ||
    ArrayBuffer.isView(value) ||
    (typeof SharedArrayBuffer !== 'undefined' && value instanceof SharedArrayBuffer)
  );
}

function normalizeString(
  value: unknown,
  maxLen: number,
  casing: 'preserve' | 'lower' | 'upper' = 'preserve',
): string | undefined {
  if (typeof value !== 'string' || isBinaryLike(value)) {
    return undefined;
  }
  const cleaned = value
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  if (cleaned.length === 0) {
    return undefined;
  }
  const bounded = cleaned.length > maxLen ? cleaned.slice(0, maxLen) : cleaned;
  if (casing === 'lower') {
    return bounded.toLowerCase();
  }
  if (casing === 'upper') {
    return bounded.toUpperCase();
  }
  return bounded;
}

function normalizePort(value: unknown): number | undefined {
  if (typeof value !== 'number' || !Number.isInteger(value)) {
    return undefined;
  }
  if (value < 0 || value > 65535) {
    return undefined;
  }
  return value;
}

function parsePortFromEndpoint(endpoint: unknown): number | undefined {
  if (typeof endpoint !== 'string') {
    return undefined;
  }
  const trimmed = endpoint.trim();
  if (trimmed.length === 0) {
    return undefined;
  }

  let portStr: string;
  if (trimmed.startsWith('[')) {
    const closeBracket = trimmed.indexOf(']');
    if (closeBracket <= 1 || trimmed[closeBracket + 1] !== ':') {
      return undefined;
    }
    portStr = trimmed.slice(closeBracket + 2);
  } else {
    const firstColon = trimmed.indexOf(':');
    // Reject bare IPv6 addresses (multiple colons) and empty hosts.
    if (firstColon <= 0 || firstColon !== trimmed.lastIndexOf(':')) {
      return undefined;
    }
    portStr = trimmed.slice(firstColon + 1);
  }

  if (!/^\d{1,5}$/.test(portStr)) {
    return undefined;
  }
  return normalizePort(Number(portStr));
}

function normalizeCount(value: unknown): number {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    return 0;
  }
  return Math.floor(value);
}

function normalizeOptionalCount(value: unknown): number | undefined {
  if (typeof value !== 'number' || !Number.isFinite(value) || value < 0) {
    return undefined;
  }
  return Math.floor(value);
}

function normalizeBoolean(value: unknown): boolean {
  return value === true;
}

function normalizePosture(
  posture: unknown,
  tlsPqc: unknown,
): TlsPostureValue | undefined {
  const normalized = normalizeString(posture, MAX_SHORT_META_LEN, 'lower');
  if (normalized && TLS_POSTURE_SET.has(normalized)) {
    return normalized as TlsPostureValue;
  }
  if (tlsPqc === true) {
    return 'pqc';
  }
  return undefined;
}

function normalizeDnsRcode(value: unknown): string | undefined {
  if (typeof value === 'number' && Number.isInteger(value) && value >= 0) {
    return String(value);
  }
  return normalizeString(value, MAX_SHORT_META_LEN, 'upper');
}

function normalizeAnomalyFlags(flags: unknown): readonly string[] {
  if (!Array.isArray(flags)) {
    return [];
  }
  const seen = new Set<string>();
  const out: string[] = [];
  for (const item of flags) {
    if (out.length >= MAX_ANOMALY_FLAGS) {
      break;
    }
    const normalized = normalizeString(item, MAX_ANOMALY_FLAG_LEN, 'lower');
    if (normalized && !seen.has(normalized)) {
      seen.add(normalized);
      out.push(normalized);
    }
  }
  return out;
}

function normalizeSessionId(session: SessionSummaryInput): string {
  const direct = normalizeString(session.sessionId, MAX_SESSION_ID_LEN);
  if (direct) {
    return direct;
  }
  if (typeof session.session === 'number' && Number.isFinite(session.session)) {
    return String(session.session).slice(0, MAX_SESSION_ID_LEN);
  }
  return normalizeString(session.session, MAX_SESSION_ID_LEN) ?? 'unknown-session';
}

/**
 * Serializes a session object into a compact, JSON-safe {@link SessionSummary}
 * using a strict field allowlist. Raw binary payloads, hex dumps, and arbitrary
 * extra properties are never included in the returned summary.
 */
export function buildSessionSummary(
  session: SessionSummaryInput,
): SessionSummary {
  const tls =
    session.tls && typeof session.tls === 'object' && !isBinaryLike(session.tls)
      ? session.tls
      : undefined;
  const dns =
    session.dns && typeof session.dns === 'object' && !isBinaryLike(session.dns)
      ? session.dns
      : undefined;

  const sessionId = normalizeSessionId(session);
  const protocol =
    normalizeString(session.protocol ?? session.proto, MAX_PROTOCOL_LEN, 'lower') ??
    'unknown';

  const srcPort =
    normalizePort(session.srcPort) ?? parsePortFromEndpoint(session.clientEndpoint);
  const dstPort =
    normalizePort(session.dstPort) ?? parsePortFromEndpoint(session.serverEndpoint);

  const sni = normalizeString(
    session.sni ?? session.tlsSni ?? tls?.sni,
    MAX_HOST_LEN,
    'lower',
  );
  const alpn = normalizeString(
    session.alpn ?? tls?.alpn,
    MAX_SHORT_META_LEN,
    'lower',
  );
  const tlsVersion = normalizeString(
    session.tlsVersion ?? tls?.version,
    MAX_SHORT_META_LEN,
  );
  const tlsPosture = normalizePosture(
    session.tlsPosture ?? tls?.posture,
    session.tlsPqc,
  );
  const pqcKeyExchange = normalizeString(
    session.pqcKeyExchange ?? tls?.pqcKeyExchange,
    MAX_SHORT_META_LEN,
  );
  const ja4 = normalizeString(
    session.ja4 ?? session.tlsJa4 ?? tls?.ja4,
    MAX_JA4_LEN,
  );

  const asn = normalizeString(
    session.asn ?? session.asnDst ?? session.asnSrc,
    MAX_SHORT_META_LEN,
    'upper',
  );
  const asnOrg = normalizeString(
    session.asnOrg ?? session.asnOrgDst ?? session.asnOrgSrc,
    MAX_ORG_LEN,
  );

  const dnsQname = normalizeString(
    session.dnsQname ?? dns?.qname,
    MAX_HOST_LEN,
    'lower',
  );
  const dnsRcode = normalizeDnsRcode(session.dnsRcode ?? dns?.rcode);

  const packetCount = normalizeCount(session.packetCount);
  const byteCount = normalizeCount(session.byteCount);
  const retransmitCount = normalizeOptionalCount(session.retransmitCount);
  const resetCount = normalizeOptionalCount(session.resetCount);
  const nxdomainCount = normalizeOptionalCount(session.nxdomainCount);
  const hasRetransmit =
    normalizeBoolean(session.hasRetransmit) ||
    normalizeBoolean(session.tcpRetransmit) ||
    (retransmitCount !== undefined && retransmitCount > 0);
  const hasReset =
    normalizeBoolean(session.hasReset) ||
    normalizeBoolean(session.tcpFlagsRst) ||
    (resetCount !== undefined && resetCount > 0);
  const anomalyFlags = normalizeAnomalyFlags(session.anomalyFlags);

  return {
    sessionId,
    protocol,
    ...(srcPort !== undefined ? { srcPort } : {}),
    ...(dstPort !== undefined ? { dstPort } : {}),
    ...(sni !== undefined ? { sni } : {}),
    ...(alpn !== undefined ? { alpn } : {}),
    ...(tlsVersion !== undefined ? { tlsVersion } : {}),
    ...(tlsPosture !== undefined ? { tlsPosture } : {}),
    ...(pqcKeyExchange !== undefined ? { pqcKeyExchange } : {}),
    ...(ja4 !== undefined ? { ja4 } : {}),
    ...(asn !== undefined ? { asn } : {}),
    ...(asnOrg !== undefined ? { asnOrg } : {}),
    ...(dnsQname !== undefined ? { dnsQname } : {}),
    ...(dnsRcode !== undefined ? { dnsRcode } : {}),
    packetCount,
    byteCount,
    hasRetransmit,
    hasReset,
    ...(retransmitCount !== undefined ? { retransmitCount } : {}),
    ...(resetCount !== undefined ? { resetCount } : {}),
    ...(nxdomainCount !== undefined ? { nxdomainCount } : {}),
    anomalyFlags,
  };
}
