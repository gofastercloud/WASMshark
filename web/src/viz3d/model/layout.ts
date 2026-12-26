import { AsnResolver, parseIp, type NetworkClass } from '../../asn/index.ts';
import { classifyPacketPosture, mergePqcPosture } from './colors.ts';
import type {
  AsnRing, ConstellationGraph, FlowConduit, HostNode, HoverTargetInfo,
  PqcPosture, StrataPoint, Vec3, VizPacketInput, WaterfallScene,
} from './types.ts';

/** Configuration options for {@link buildConstellationLayout}. */
export interface ConstellationLayoutOptions {
  readonly asnResolver?: AsnResolver;
  readonly orbitSpacing?: number;
  readonly minRingRadius?: number;
  readonly hostSpacing?: number;
}

/** Configuration options for {@link buildWaterfallLayout}. */
export interface WaterfallLayoutOptions {
  readonly laneSpacing?: number;
  readonly stratumSpacing?: number;
}

interface ResolvedEndpoint {
  readonly ip: string;
  readonly ringId: string;
  readonly asn: string | null;
  readonly org: string;
  readonly networkClass: NetworkClass | 'UNKNOWN';
  readonly cidr?: string;
}

interface MutableRingAcc {
  readonly id: string;
  readonly asn: string | null;
  readonly org: string;
  readonly networkClass: NetworkClass | 'UNKNOWN';
  readonly cidr?: string;
  readonly hostIds: Set<string>;
  readonly protocols: Set<string>;
  readonly ja4List: Set<string>;
  packetCount: number;
  byteCount: number;
  posture: PqcPosture | null;
  hasAnomaly: boolean;
}

interface MutableHostAcc {
  readonly ip: string;
  readonly ringId: string;
  readonly asn: string | null;
  readonly org: string;
  readonly protocols: Set<string>;
  readonly ja4List: Set<string>;
  readonly packetIndices: number[];
  packetCount: number;
  byteCount: number;
  posture: PqcPosture | null;
  hasAnomaly: boolean;
}

interface MutableConduitAcc {
  readonly id: string;
  readonly sessionId?: string;
  readonly srcIp: string;
  readonly dstIp: string;
  readonly srcRingId: string;
  readonly dstRingId: string;
  readonly protocol: string;
  readonly srcPort?: number;
  readonly dstPort?: number;
  readonly packetIndices: number[];
  packetCount: number;
  byteCount: number;
  posture: PqcPosture | null;
  hasAnomaly: boolean;
  ja4?: string;
  sni?: string;
}

const DEFAULT_ORBIT_SPACING = 28;
const DEFAULT_MIN_RING_RADIUS = 8;
const DEFAULT_HOST_SPACING = 4.5;
const DEFAULT_LANE_SPACING = 4;
const DEFAULT_STRATUM_SPACING = 5;

const PROTOCOL_STRATA_ORDER: Readonly<Record<string, number>> = {
  dns: 0,
  arp: 1,
  icmp: 2,
  tcp: 3,
  udp: 4,
  http: 5,
  tls: 6,
  quic: 7,
};

function deriveSubnetFallback(ip: string): string | undefined {
  const parsed = parseIp(ip);
  if (!parsed) {
    return undefined;
  }
  if (parsed.version === 4) {
    const parts = ip.split('.');
    if (parts.length === 4) {
      return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
    }
  }
  const slash48 = (parsed.value >> 80n) & 0xffffffffffffn;
  const hex = slash48.toString(16).padStart(12, '0');
  return `${hex.slice(0, 4)}:${hex.slice(4, 8)}:${hex.slice(8, 12)}::/48`;
}

function resolveEndpoint(
  ip: string,
  explicitAsn: string | undefined,
  explicitOrg: string | undefined,
  explicitNetClass: NetworkClass | undefined,
  resolver: AsnResolver | undefined,
): ResolvedEndpoint {
  const safeIp = ip.trim() || '0.0.0.0';
  const lookup = resolver && safeIp !== '0.0.0.0' ? resolver.lookup(safeIp) : null;
  const asn = explicitAsn?.trim() || lookup?.asn || null;
  const networkClass: NetworkClass | 'UNKNOWN' =
    explicitNetClass ?? lookup?.networkClass ?? 'UNKNOWN';
  const org = explicitOrg?.trim() || lookup?.org || (asn ? asn : 'Unknown Network');
  const cidr = lookup?.prefix ?? deriveSubnetFallback(safeIp);

  let ringId: string;
  if (asn) {
    ringId = asn.toUpperCase().startsWith('AS') ? asn.toUpperCase() : `AS${asn}`;
  } else if (cidr) {
    ringId = `${networkClass}:${cidr}`;
  } else {
    ringId = `UNKNOWN:${safeIp}`;
  }

  return {
    ip: safeIp,
    ringId,
    asn: asn ? (asn.toUpperCase().startsWith('AS') ? asn.toUpperCase() : `AS${asn}`) : null,
    org,
    networkClass,
    cidr,
  };
}

function computeBezierControlPoints(
  p0: Vec3,
  p3: Vec3,
  parallelIndex: number,
  parallelCount: number,
): readonly [Vec3, Vec3, Vec3, Vec3] {
  const dx = p3.x - p0.x;
  const dy = p3.y - p0.y;
  const dz = p3.z - p0.z;
  const dist = Math.hypot(dx, dy, dz);

  const laneOffset =
    parallelCount > 1 ? (parallelIndex - (parallelCount - 1) / 2) * 2.2 : 0;
  const arcHeight = Math.max(3, dist * 0.28) + Math.abs(laneOffset) * 0.6;

  // Perpendicular lateral vector in XZ plane for parallel conduit separation
  const xzLen = Math.hypot(dx, dz) || 1;
  const perpX = (-dz / xzLen) * laneOffset;
  const perpZ = (dx / xzLen) * laneOffset;

  const p1: Vec3 = {
    x: p0.x + dx * 0.33 + perpX,
    y: p0.y + dy * 0.33 + arcHeight,
    z: p0.z + dz * 0.33 + perpZ,
  };
  const p2: Vec3 = {
    x: p0.x + dx * 0.67 + perpX,
    y: p0.y + dy * 0.67 + arcHeight,
    z: p0.z + dz * 0.67 + perpZ,
  };

  return [p0, p1, p2, p3];
}

interface MutableEntityStats {
  readonly protocols: Set<string>;
  readonly ja4List: Set<string>;
  packetCount: number;
  byteCount: number;
  posture: PqcPosture | null;
  hasAnomaly: boolean;
}

function recordEntityStats(
  target: MutableEntityStats,
  packet: VizPacketInput,
  posture: PqcPosture,
  hasAnomaly: boolean,
): void {
  target.packetCount += 1;
  target.byteCount += Math.max(0, packet.length);
  if (packet.protocol) {
    target.protocols.add(packet.protocol.toUpperCase());
  }
  if (packet.tlsJa4) {
    target.ja4List.add(packet.tlsJa4);
  }
  target.posture = target.posture ? mergePqcPosture(target.posture, posture) : posture;
  target.hasAnomaly = target.hasAnomaly || hasAnomaly;
}

function updateRingAcc(
  rings: Map<string, MutableRingAcc>,
  ep: ResolvedEndpoint,
  packet: VizPacketInput,
  posture: PqcPosture,
  hasAnomaly: boolean,
): void {
  let ring = rings.get(ep.ringId);
  if (!ring) {
    ring = {
      id: ep.ringId,
      asn: ep.asn,
      org: ep.org,
      networkClass: ep.networkClass,
      cidr: ep.cidr,
      hostIds: new Set(),
      protocols: new Set(),
      ja4List: new Set(),
      packetCount: 0,
      byteCount: 0,
      posture: null,
      hasAnomaly: false,
    };
    rings.set(ep.ringId, ring);
  }
  ring.hostIds.add(ep.ip);
  recordEntityStats(ring, packet, posture, hasAnomaly);
}

function updateHostAcc(
  hosts: Map<string, MutableHostAcc>,
  ep: ResolvedEndpoint,
  packet: VizPacketInput,
  posture: PqcPosture,
  hasAnomaly: boolean,
): void {
  let host = hosts.get(ep.ip);
  if (!host) {
    host = {
      ip: ep.ip,
      ringId: ep.ringId,
      asn: ep.asn,
      org: ep.org,
      protocols: new Set(),
      ja4List: new Set(),
      packetIndices: [],
      packetCount: 0,
      byteCount: 0,
      posture: null,
      hasAnomaly: false,
    };
    hosts.set(ep.ip, host);
  }
  host.packetIndices.push(packet.index);
  recordEntityStats(host, packet, posture, hasAnomaly);
}

/**
 * Builds a deterministic Mode 1 (Constellation) 3D topology graph by grouping
 * hosts into orbital ASN/subnet rings and connecting active flows with cubic
 * Bezier conduits.
 */
//bsq:future-use gofastercloud/wasmshark#5
export function buildConstellationLayout(
  packets: readonly VizPacketInput[],
  options: ConstellationLayoutOptions = {},
): ConstellationGraph {
  if (packets.length === 0) {
    return {
      mode: 'constellation',
      rings: [],
      nodes: [],
      conduits: [],
      totalPackets: 0,
      totalBytes: 0,
    };
  }

  const resolver = options.asnResolver;
  const orbitSpacing = options.orbitSpacing ?? DEFAULT_ORBIT_SPACING;
  const minRingRadius = options.minRingRadius ?? DEFAULT_MIN_RING_RADIUS;
  const hostSpacing = options.hostSpacing ?? DEFAULT_HOST_SPACING;

  const ringAccs = new Map<string, MutableRingAcc>();
  const hostAccs = new Map<string, MutableHostAcc>();
  const conduitAccs = new Map<string, MutableConduitAcc>();
  const endpointCache = new Map<string, ResolvedEndpoint>();

  const getOrResolveEndpoint = (
    ip: string,
    explicitAsn?: string,
    explicitOrg?: string,
    explicitNetClass?: NetworkClass,
  ): ResolvedEndpoint => {
    const key = ip.trim() || '0.0.0.0';
    const cached = endpointCache.get(key);
    if (cached) return cached;
    const resolved = resolveEndpoint(key, explicitAsn, explicitOrg, explicitNetClass, resolver);
    endpointCache.set(key, resolved);
    return resolved;
  };

  let totalBytes = 0;

  for (const packet of packets) {
    const safeLen = Math.max(0, packet.length);
    totalBytes += safeLen;

    const { posture, hasAnomaly } = classifyPacketPosture(packet);
    const srcEp = getOrResolveEndpoint(packet.srcIp, packet.asnSrc, packet.asnOrgSrc, packet.networkClassSrc);
    const dstEp = getOrResolveEndpoint(packet.dstIp, packet.asnDst, packet.asnOrgDst, packet.networkClassDst);

    updateRingAcc(ringAccs, srcEp, packet, posture, hasAnomaly);
    if (dstEp.ringId !== srcEp.ringId) updateRingAcc(ringAccs, dstEp, packet, posture, hasAnomaly);

    updateHostAcc(hostAccs, srcEp, packet, posture, hasAnomaly);
    if (dstEp.ip !== srcEp.ip) updateHostAcc(hostAccs, dstEp, packet, posture, hasAnomaly);

    const proto = (packet.protocol || 'UNKNOWN').toUpperCase();
    const portKey = packet.dstPort ?? 0;
    const sessionKey = packet.sessionId ?? '';
    const conduitId = sessionKey
      ? `${srcEp.ip}->${dstEp.ip}:${proto}:${portKey}#${sessionKey}`
      : `${srcEp.ip}->${dstEp.ip}:${proto}:${portKey}`;

    let conduit = conduitAccs.get(conduitId);
    if (!conduit) {
      conduit = {
        id: conduitId,
        sessionId: packet.sessionId,
        srcIp: srcEp.ip,
        dstIp: dstEp.ip,
        srcRingId: srcEp.ringId,
        dstRingId: dstEp.ringId,
        protocol: proto,
        srcPort: packet.srcPort,
        dstPort: packet.dstPort,
        packetIndices: [],
        packetCount: 0,
        byteCount: 0,
        posture: null,
        hasAnomaly: false,
        ja4: packet.tlsJa4,
        sni: packet.tlsSni,
      };
      conduitAccs.set(conduitId, conduit);
    }
    conduit.packetIndices.push(packet.index);
    conduit.packetCount += 1;
    conduit.byteCount += safeLen;
    conduit.posture = conduit.posture
      ? mergePqcPosture(conduit.posture, posture)
      : posture;
    conduit.hasAnomaly = conduit.hasAnomaly || hasAnomaly;
    if (!conduit.ja4 && packet.tlsJa4) {
      conduit.ja4 = packet.tlsJa4;
    }
    if (!conduit.sni && packet.tlsSni) {
      conduit.sni = packet.tlsSni;
    }
  }

  const sortedRingIds = Array.from(ringAccs.keys()).sort();
  const rings: AsnRing[] = [];
  const hostPositionMap = new Map<string, Vec3>();
  const nodes: HostNode[] = [];

  const ringCount = sortedRingIds.length;
  for (let rIdx = 0; rIdx < ringCount; rIdx++) {
    const ringId = sortedRingIds[rIdx]!;
    const acc = ringAccs.get(ringId)!;
    const sortedHostIds = Array.from(acc.hostIds).sort();

    const ringRadius = Math.max(
      minRingRadius,
      (sortedHostIds.length * hostSpacing) / (2 * Math.PI),
    );
    const orbitDist = ringCount <= 1 ? 0 : orbitSpacing + ringRadius * 0.6;
    const ringAngle = ringCount <= 1 ? 0 : (2 * Math.PI * rIdx) / ringCount;
    const center: Vec3 = {
      x: Math.cos(ringAngle) * orbitDist,
      y: 0,
      z: Math.sin(ringAngle) * orbitDist,
    };

    rings.push({
      id: acc.id,
      asn: acc.asn,
      org: acc.org,
      networkClass: acc.networkClass,
      cidr: acc.cidr,
      center,
      radius: ringRadius,
      hostIds: sortedHostIds,
      packetCount: acc.packetCount,
      byteCount: acc.byteCount,
      protocols: Array.from(acc.protocols).sort(),
      ja4List: Array.from(acc.ja4List).sort(),
      posture: acc.posture ?? 'PQC_OFFERED_CLASSICAL_SELECTED',
      hasAnomaly: acc.hasAnomaly,
    });

    const hostCount = sortedHostIds.length;
    for (let hIdx = 0; hIdx < hostCount; hIdx++) {
      const ip = sortedHostIds[hIdx]!;
      const hAcc = hostAccs.get(ip)!;
      const hostAngle = (2 * Math.PI * hIdx) / Math.max(1, hostCount);
      const pos: Vec3 = {
        x: center.x + Math.cos(hostAngle) * ringRadius,
        y: center.y,
        z: center.z + Math.sin(hostAngle) * ringRadius,
      };
      hostPositionMap.set(ip, pos);
      nodes.push({
        id: ip,
        ip,
        ringId: hAcc.ringId,
        asn: hAcc.asn,
        org: hAcc.org,
        position: pos,
        radius: 0.75 + Math.min(2.5, Math.log10(Math.max(1, hAcc.byteCount)) * 0.35),
        packetCount: hAcc.packetCount,
        byteCount: hAcc.byteCount,
        protocols: Array.from(hAcc.protocols).sort(),
        ja4List: Array.from(hAcc.ja4List).sort(),
        posture: hAcc.posture ?? 'PQC_OFFERED_CLASSICAL_SELECTED',
        hasAnomaly: hAcc.hasAnomaly,
        packetIndices: hAcc.packetIndices,
      });
    }
  }

  // Group conduits by undirected/directed endpoint pair so parallel flows fan out cleanly
  const sortedConduitIds = Array.from(conduitAccs.keys()).sort();
  const pairGroups = new Map<string, string[]>();
  for (const id of sortedConduitIds) {
    const c = conduitAccs.get(id)!;
    const pairKey = `${c.srcIp}->${c.dstIp}`;
    const list = pairGroups.get(pairKey);
    if (list) {
      list.push(id);
    } else {
      pairGroups.set(pairKey, [id]);
    }
  }

  const conduits: FlowConduit[] = [];
  for (const id of sortedConduitIds) {
    const c = conduitAccs.get(id)!;
    const p0 = hostPositionMap.get(c.srcIp) ?? { x: 0, y: 0, z: 0 };
    const p3 = hostPositionMap.get(c.dstIp) ?? { x: 0, y: 0, z: 0 };
    const siblings = pairGroups.get(`${c.srcIp}->${c.dstIp}`) ?? [id];
    const pIdx = siblings.indexOf(id);

    conduits.push({
      id: c.id,
      sessionId: c.sessionId,
      srcIp: c.srcIp,
      dstIp: c.dstIp,
      srcRingId: c.srcRingId,
      dstRingId: c.dstRingId,
      protocol: c.protocol,
      srcPort: c.srcPort,
      dstPort: c.dstPort,
      controlPoints: computeBezierControlPoints(p0, p3, pIdx, siblings.length),
      packetCount: c.packetCount,
      byteCount: c.byteCount,
      posture: c.posture ?? 'PQC_OFFERED_CLASSICAL_SELECTED',
      hasAnomaly: c.hasAnomaly,
      ja4: c.ja4,
      sni: c.sni,
      packetIndices: c.packetIndices,
    });
  }

  return {
    mode: 'constellation',
    rings,
    nodes,
    conduits,
    totalPackets: packets.length,
    totalBytes,
  };
}

/**
 * Projects packets into Mode 2 (3D Time-Strata Waterfall) coordinates:
 * - `X`: normalized time `[0, 1]`
 * - `Y`: protocol/port stratum
 * - `Z`: deterministic flow/ASN lane
 */
//bsq:future-use gofastercloud/wasmshark#5
export function buildWaterfallLayout(
  packets: readonly VizPacketInput[],
  options: WaterfallLayoutOptions = {},
): WaterfallScene {
  if (packets.length === 0) {
    return { mode: 'waterfall', points: [], minTimestampSec: 0, maxTimestampSec: 0, strataLabels: [], laneIds: [] };
  }

  const laneSpacing = options.laneSpacing ?? DEFAULT_LANE_SPACING;
  const stratumSpacing = options.stratumSpacing ?? DEFAULT_STRATUM_SPACING;

  let minTs = Infinity;
  let maxTs = -Infinity;
  const unknownProtos = new Set<string>();
  const laneKeySet = new Set<string>();

  const packetMeta = packets.map((p) => {
    const ts = Number.isFinite(p.timestampSec) ? p.timestampSec : 0;
    if (ts < minTs) minTs = ts;
    if (ts > maxTs) maxTs = ts;

    const protoLower = (p.protocol || 'unknown').trim().toLowerCase();
    if (PROTOCOL_STRATA_ORDER[protoLower] === undefined) {
      unknownProtos.add(protoLower);
    }

    const ringId = p.asnSrc?.trim() || p.asnDst?.trim() || 'UNKNOWN';
    const flowId = p.sessionId ?? `${p.srcIp}->${p.dstIp}:${protoLower}`;
    const laneKey = `${ringId}|${flowId}`;
    laneKeySet.add(laneKey);

    return { packet: p, ts, protoLower, ringId, flowId, laneKey };
  });

  const sortedUnknown = Array.from(unknownProtos).sort();
  const baseStrataCount = Object.keys(PROTOCOL_STRATA_ORDER).length;
  const protoToStratum = new Map<string, number>(Object.entries(PROTOCOL_STRATA_ORDER));
  sortedUnknown.forEach((proto, idx) => {
    protoToStratum.set(proto, baseStrataCount + idx);
  });

  const strataLabels = Array.from(protoToStratum.entries())
    .sort((a, b) => a[1] - b[1])
    .map(([label]) => label.toUpperCase());

  const laneIds = Array.from(laneKeySet).sort();
  const laneToIndex = new Map<string, number>();
  laneIds.forEach((id, idx) => laneToIndex.set(id, idx));

  const span = maxTs - minTs;
  const points: StrataPoint[] = packetMeta.map(
    ({ packet, ts, protoLower, ringId, flowId, laneKey }) => {
      const normalizedTime = span > 0 ? (ts - minTs) / span : 0;
      const baseStratum = protoToStratum.get(protoLower) ?? 0;
      const port = packet.dstPort ?? packet.srcPort ?? 0;
      const portFraction = Math.min(0.85, (Math.max(0, port) % 65536) / 65536);
      const y = (baseStratum + portFraction) * stratumSpacing;
      const z = (laneToIndex.get(laneKey) ?? 0) * laneSpacing;
      const { posture, hasAnomaly } = classifyPacketPosture(packet);

      return {
        packetIndex: packet.index,
        timestampSec: ts,
        position: { x: normalizedTime, y, z },
        srcIp: packet.srcIp,
        dstIp: packet.dstIp,
        protocol: protoLower.toUpperCase(),
        port,
        flowId,
        ringId,
        posture,
        hasAnomaly,
        length: Math.max(0, packet.length),
        ja4: packet.tlsJa4,
      };
    },
  );

  return {
    mode: 'waterfall',
    points,
    minTimestampSec: minTs,
    maxTimestampSec: maxTs,
    strataLabels,
    laneIds,
  };
}

/** Builds a {@link HoverTargetInfo} summary for a host, ring, conduit, or strata point. */
//bsq:future-use gofastercloud/wasmshark#5
export function buildHoverTargetInfo(
  entity:
    | { readonly kind: 'host'; readonly node: HostNode }
    | { readonly kind: 'ring'; readonly ring: AsnRing }
    | { readonly kind: 'conduit'; readonly conduit: FlowConduit; readonly org?: string; readonly asn?: string | null }
    | { readonly kind: 'point'; readonly point: StrataPoint; readonly org?: string; readonly asn?: string | null },
): HoverTargetInfo {
  if (entity.kind === 'host' || entity.kind === 'ring') {
    const src = entity.kind === 'host' ? entity.node : entity.ring;
    return {
      kind: entity.kind,
      id: src.id,
      ...(entity.kind === 'host' ? { ip: entity.node.ip } : {}),
      asn: src.asn,
      org: src.org,
      packetCount: src.packetCount,
      byteCount: src.byteCount,
      activeProtocols: src.protocols,
      ja4: src.ja4List,
      pqcBadge: src.posture,
      hasAnomaly: src.hasAnomaly,
    };
  }
  if (entity.kind === 'conduit') {
    const c = entity.conduit;
    return {
      kind: 'conduit',
      id: c.id,
      srcIp: c.srcIp,
      dstIp: c.dstIp,
      asn: entity.asn ?? null,
      org: entity.org ?? `${c.srcRingId} -> ${c.dstRingId}`,
      packetCount: c.packetCount,
      byteCount: c.byteCount,
      activeProtocols: [c.protocol],
      ja4: c.ja4 ? [c.ja4] : [],
      pqcBadge: c.posture,
      hasAnomaly: c.hasAnomaly,
    };
  }
  const p = entity.point;
  return {
    kind: 'point',
    id: `pkt-${p.packetIndex}`,
    srcIp: p.srcIp,
    dstIp: p.dstIp,
    asn: entity.asn ?? null,
    org: entity.org ?? p.ringId,
    packetCount: 1,
    byteCount: p.length,
    activeProtocols: [p.protocol],
    ja4: p.ja4 ? [p.ja4] : [],
    pqcBadge: p.posture,
    hasAnomaly: p.hasAnomaly,
  };
}
