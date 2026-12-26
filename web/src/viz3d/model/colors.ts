import type { ColorMode, ColorSpec, PqcPosture, VizPacketInput } from './types.ts';

const POSTURE_COLORS: Record<PqcPosture, ColorSpec> = {
  PQC_PROTECTED: {
    hex: '#00e5ff',
    rgb: [0, 229, 255],
    emissiveHex: '#00ffa3',
    emissiveIntensity: 0.85,
    pulseSpeed: 0,
    opacity: 0.95,
    label: 'PQC Protected (ML-KEM)',
  },
  PQC_OFFERED_CLASSICAL_SELECTED: {
    hex: '#f59e0b',
    rgb: [245, 158, 11],
    emissiveHex: '#d97706',
    emissiveIntensity: 0.55,
    pulseSpeed: 0,
    opacity: 0.9,
    label: 'Classical ECDHE / PQC Offered',
  },
  WEAK_OR_DEPRECATED: {
    hex: '#ef4444',
    rgb: [239, 68, 68],
    emissiveHex: '#ff1744',
    emissiveIntensity: 1.0,
    pulseSpeed: 2.4,
    opacity: 0.98,
    label: 'Weak / Deprecated / Anomaly',
  },
};

const PROTOCOL_PALETTE: Record<string, ColorSpec> = {
  tls: {
    hex: '#38bdf8',
    rgb: [56, 189, 248],
    emissiveHex: '#0284c7',
    emissiveIntensity: 0.5,
    pulseSpeed: 0,
    opacity: 0.92,
    label: 'TLS',
  },
  quic: {
    hex: '#2dd4bf',
    rgb: [45, 212, 191],
    emissiveHex: '#0d9488',
    emissiveIntensity: 0.55,
    pulseSpeed: 0,
    opacity: 0.92,
    label: 'QUIC',
  },
  http: {
    hex: '#fb923c',
    rgb: [251, 146, 60],
    emissiveHex: '#ea580c',
    emissiveIntensity: 0.45,
    pulseSpeed: 0,
    opacity: 0.9,
    label: 'HTTP',
  },
  dns: {
    hex: '#a78bfa',
    rgb: [167, 139, 250],
    emissiveHex: '#7c3aed',
    emissiveIntensity: 0.45,
    pulseSpeed: 0,
    opacity: 0.9,
    label: 'DNS',
  },
  tcp: {
    hex: '#60a5fa',
    rgb: [96, 165, 250],
    emissiveHex: '#2563eb',
    emissiveIntensity: 0.35,
    pulseSpeed: 0,
    opacity: 0.88,
    label: 'TCP',
  },
  udp: {
    hex: '#34d399',
    rgb: [52, 211, 153],
    emissiveHex: '#059669',
    emissiveIntensity: 0.35,
    pulseSpeed: 0,
    opacity: 0.88,
    label: 'UDP',
  },
  icmp: {
    hex: '#f472b6',
    rgb: [244, 114, 182],
    emissiveHex: '#db2777',
    emissiveIntensity: 0.45,
    pulseSpeed: 0,
    opacity: 0.9,
    label: 'ICMP',
  },
  arp: {
    hex: '#94a3b8',
    rgb: [148, 163, 184],
    emissiveHex: '#64748b',
    emissiveIntensity: 0.25,
    pulseSpeed: 0,
    opacity: 0.85,
    label: 'ARP',
  },
};

const FALLBACK_PROTOCOL_COLORS: readonly ColorSpec[] = [
  {
    hex: '#818cf8',
    rgb: [129, 140, 248],
    emissiveHex: '#4f46e5',
    emissiveIntensity: 0.35,
    pulseSpeed: 0,
    opacity: 0.88,
    label: 'Other',
  },
  {
    hex: '#e879f9',
    rgb: [232, 121, 249],
    emissiveHex: '#c026d3',
    emissiveIntensity: 0.35,
    pulseSpeed: 0,
    opacity: 0.88,
    label: 'Other',
  },
  {
    hex: '#22d3ee',
    rgb: [34, 211, 238],
    emissiveHex: '#0891b2',
    emissiveIntensity: 0.35,
    pulseSpeed: 0,
    opacity: 0.88,
    label: 'Other',
  },
];

const POSTURE_SEVERITY: Record<PqcPosture, number> = {
  PQC_PROTECTED: 0,
  PQC_OFFERED_CLASSICAL_SELECTED: 1,
  WEAK_OR_DEPRECATED: 2,
};

function isDnsAnomaly(dnsRcode: string | number | undefined): boolean {
  if (dnsRcode === undefined) {
    return false;
  }
  if (typeof dnsRcode === 'number') {
    return dnsRcode !== 0;
  }
  const normalized = dnsRcode.trim().toUpperCase();
  return normalized.length > 0 && normalized !== 'NOERROR' && normalized !== '0';
}

function isCleartextProtocol(protocol: string): boolean {
  const normalized = protocol.trim().toLowerCase();
  return normalized === 'http' || normalized === 'ftp' || normalized === 'telnet';
}

/**
 * Classifies a packet's {@link PqcPosture} and whether it exhibits a transport,
 * DNS, or cryptographic anomaly.
 */
export function classifyPacketPosture(packet: VizPacketInput): {
  readonly posture: PqcPosture;
  readonly hasAnomaly: boolean;
} {
  const hasAnomaly =
    packet.tcpFlagsRst === true ||
    packet.tcpRetransmit === true ||
    isDnsAnomaly(packet.dnsRcode);

  if (hasAnomaly) {
    return { posture: 'WEAK_OR_DEPRECATED', hasAnomaly: true };
  }

  if (packet.pqcPosture !== undefined) {
    return { posture: packet.pqcPosture, hasAnomaly: false };
  }

  if (packet.tlsPosture === 'pqc' || packet.tlsPosture === 'hybrid' || packet.tlsPqc === true) {
    return { posture: 'PQC_PROTECTED', hasAnomaly: false };
  }

  if (packet.tlsPosture === 'legacy') {
    return { posture: 'WEAK_OR_DEPRECATED', hasAnomaly: false };
  }

  if (packet.tlsPosture === 'classical' || packet.pqcOffered === true) {
    return { posture: 'PQC_OFFERED_CLASSICAL_SELECTED', hasAnomaly: false };
  }

  if (isCleartextProtocol(packet.protocol)) {
    return { posture: 'WEAK_OR_DEPRECATED', hasAnomaly: false };
  }

  return { posture: 'PQC_OFFERED_CLASSICAL_SELECTED', hasAnomaly: false };
}

/**
 * Merges two {@link PqcPosture} values using worst-case security posture precedence
 * (`WEAK_OR_DEPRECATED` > `PQC_OFFERED_CLASSICAL_SELECTED` > `PQC_PROTECTED`).
 */
export function mergePqcPosture(a: PqcPosture, b: PqcPosture): PqcPosture {
  return POSTURE_SEVERITY[a] >= POSTURE_SEVERITY[b] ? a : b;
}

/** Returns the colour and emissive posture descriptor for a {@link PqcPosture}. */
export function getPostureColor(posture: PqcPosture, hasAnomaly = false): ColorSpec {
  if (hasAnomaly) {
    return POSTURE_COLORS.WEAK_OR_DEPRECATED;
  }
  return POSTURE_COLORS[posture];
}

/** Returns a deterministic colour descriptor for a network or application protocol. */
export function getProtocolColor(protocol: string): ColorSpec {
  const normalized = protocol.trim().toLowerCase();
  const known = PROTOCOL_PALETTE[normalized];
  if (known !== undefined) {
    return known;
  }
  let hash = 0;
  for (let i = 0; i < normalized.length; i++) {
    hash = (hash * 31 + normalized.charCodeAt(i)) >>> 0;
  }
  const base = FALLBACK_PROTOCOL_COLORS[hash % FALLBACK_PROTOCOL_COLORS.length]!;
  return {
    ...base,
    label: protocol.trim().length > 0 ? protocol.trim().toUpperCase() : 'UNKNOWN',
  };
}

/** Resolves the active {@link ColorSpec} for either `'pqc'` or `'protocol'` colouring mode. */
//bsq:future-use gofastercloud/wasmshark#5
export function resolveEntityColor(
  colorMode: ColorMode,
  posture: PqcPosture,
  protocol: string,
  hasAnomaly = false,
): ColorSpec {
  if (colorMode === 'protocol') {
    if (hasAnomaly) {
      return {
        ...getProtocolColor(protocol),
        emissiveHex: POSTURE_COLORS.WEAK_OR_DEPRECATED.emissiveHex,
        emissiveIntensity: POSTURE_COLORS.WEAK_OR_DEPRECATED.emissiveIntensity,
        pulseSpeed: POSTURE_COLORS.WEAK_OR_DEPRECATED.pulseSpeed,
      };
    }
    return getProtocolColor(protocol);
  }
  return getPostureColor(posture, hasAnomaly);
}
