import {
  compileFilter,
  escapeFilterString,
  PROTOCOL_VALUES,
  type CompileFilterOptions,
  type FilterDiagnostic,
} from '../../filter/index.ts';
import type {
  ConstellationGraph,
  SelectionTarget,
  VizPacketInput,
  WaterfallScene,
} from './types.ts';

const KNOWN_PROTOCOLS: ReadonlySet<string> = new Set(PROTOCOL_VALUES);

const HIGHLIGHT_OPACITY = 1.0;
const DIM_OPACITY = 0.18;

/** Per-entity highlight, dim, and opacity masks for Mode 1 (Constellation). */
export interface SceneFilterMask {
  readonly hasActiveFilter: boolean;
  readonly highlightedNodeIds: ReadonlySet<string>;
  readonly dimmedNodeIds: ReadonlySet<string>;
  readonly highlightedConduitIds: ReadonlySet<string>;
  readonly dimmedConduitIds: ReadonlySet<string>;
  readonly highlightedRingIds: ReadonlySet<string>;
  readonly dimmedRingIds: ReadonlySet<string>;
  readonly nodeOpacity: ReadonlyMap<string, number>;
  readonly conduitOpacity: ReadonlyMap<string, number>;
}

/** Per-point highlight, dim, and opacity masks for Mode 2 (Waterfall). */
export interface WaterfallFilterMask {
  readonly hasActiveFilter: boolean;
  readonly highlightedPacketIndices: ReadonlySet<number>;
  readonly dimmedPacketIndices: ReadonlySet<number>;
  readonly pointOpacity: ReadonlyMap<number, number>;
}

/** Options for {@link computeSceneFilterMask} and {@link computeWaterfallFilterMask}. */
export interface FilterMaskOptions {
  readonly forceActive?: boolean;
  readonly highlightOpacity?: number;
  readonly dimOpacity?: number;
}

function normalizeAsnLiteral(asn: string): string {
  const trimmed = asn.trim().toUpperCase();
  return trimmed.startsWith('AS') ? trimmed : `AS${trimmed}`;
}

function buildFlowPredicate(
  srcIp: string,
  dstIp: string,
  protocol?: string,
): string {
  const parts = [`ip.src == ${srcIp}`, `ip.dst == ${dstIp}`];
  if (protocol) {
    const protoLower = protocol.trim().toLowerCase();
    if (KNOWN_PROTOCOLS.has(protoLower)) {
      parts.push(`proto == ${protoLower}`);
    }
  }
  return parts.join(' && ');
}

/**
 * Converts a clicked 3D host, ASN ring, flow conduit, or strata point into
 * a Wireshark-style display-filter expression compatible with `web/src/filter/`.
 */
//bsq:future-use gofastercloud/wasmshark#5
export function selectionToFilterExpr(target: SelectionTarget): string {
  switch (target.kind) {
    case 'host':
      return `ip == ${target.ip}`;
    case 'ring': {
      if (target.asn && target.asn.trim().length > 0) {
        return `asn == ${normalizeAsnLiteral(target.asn)}`;
      }
      if (target.cidr && target.cidr.trim().length > 0) {
        return `net == ${target.cidr.trim()}`;
      }
      if (target.org && target.org.trim().length > 0) {
        return `asn.org == "${escapeFilterString(target.org.trim())}"`;
      }
      return '';
    }
    case 'conduit': {
      if (target.sessionId && target.sessionId.trim().length > 0) {
        return `session == "${escapeFilterString(target.sessionId.trim())}"`;
      }
      const base = buildFlowPredicate(target.srcIp, target.dstIp, target.protocol);
      if (target.dstPort !== undefined && target.dstPort > 0) {
        return `${base} && port == ${target.dstPort}`;
      }
      return base;
    }
    case 'point':
      return buildFlowPredicate(target.srcIp, target.dstIp, target.protocol);
  }
}

function toIndexSet(indices: ReadonlySet<number> | readonly number[]): ReadonlySet<number> {
  return indices instanceof Set ? indices : new Set(indices);
}

/**
 * Computes highlight/dim sets and opacity maps for all rings, nodes, and conduits
 * in a {@link ConstellationGraph} given the active filtered packet indices.
 */
export function computeSceneFilterMask(
  graph: ConstellationGraph,
  filteredPacketIndices: ReadonlySet<number> | readonly number[],
  options: FilterMaskOptions = {},
): SceneFilterMask {
  const activeSet = toIndexSet(filteredPacketIndices);
  const highlightAlpha = options.highlightOpacity ?? HIGHLIGHT_OPACITY;
  const dimAlpha = options.dimOpacity ?? DIM_OPACITY;
  const hasActiveFilter =
    options.forceActive ?? (graph.totalPackets > 0 && activeSet.size < graph.totalPackets);

  const highlightedNodeIds = new Set<string>();
  const dimmedNodeIds = new Set<string>();
  const highlightedConduitIds = new Set<string>();
  const dimmedConduitIds = new Set<string>();
  const highlightedRingIds = new Set<string>();
  const dimmedRingIds = new Set<string>();
  const nodeOpacity = new Map<string, number>();
  const conduitOpacity = new Map<string, number>();

  for (const node of graph.nodes) {
    const matched = !hasActiveFilter || node.packetIndices.some((idx) => activeSet.has(idx));
    if (matched) {
      highlightedNodeIds.add(node.id);
      nodeOpacity.set(node.id, highlightAlpha);
    } else {
      dimmedNodeIds.add(node.id);
      nodeOpacity.set(node.id, dimAlpha);
    }
  }

  for (const conduit of graph.conduits) {
    const matched = !hasActiveFilter || conduit.packetIndices.some((idx) => activeSet.has(idx));
    if (matched) {
      highlightedConduitIds.add(conduit.id);
      conduitOpacity.set(conduit.id, highlightAlpha);
    } else {
      dimmedConduitIds.add(conduit.id);
      conduitOpacity.set(conduit.id, dimAlpha);
    }
  }

  for (const ring of graph.rings) {
    const matched =
      !hasActiveFilter || ring.hostIds.some((hostId) => highlightedNodeIds.has(hostId));
    if (matched) {
      highlightedRingIds.add(ring.id);
    } else {
      dimmedRingIds.add(ring.id);
    }
  }

  return {
    hasActiveFilter,
    highlightedNodeIds,
    dimmedNodeIds,
    highlightedConduitIds,
    dimmedConduitIds,
    highlightedRingIds,
    dimmedRingIds,
    nodeOpacity,
    conduitOpacity,
  };
}

/**
 * Computes highlight/dim sets and opacity maps for all {@link StrataPoint}s
 * in a {@link WaterfallScene} given the active filtered packet indices.
 */
//bsq:future-use gofastercloud/wasmshark#5
export function computeWaterfallFilterMask(
  scene: WaterfallScene,
  filteredPacketIndices: ReadonlySet<number> | readonly number[],
  options: FilterMaskOptions = {},
): WaterfallFilterMask {
  const activeSet = toIndexSet(filteredPacketIndices);
  const highlightAlpha = options.highlightOpacity ?? HIGHLIGHT_OPACITY;
  const dimAlpha = options.dimOpacity ?? DIM_OPACITY;
  const hasActiveFilter =
    options.forceActive ?? (scene.points.length > 0 && activeSet.size < scene.points.length);

  const highlightedPacketIndices = new Set<number>();
  const dimmedPacketIndices = new Set<number>();
  const pointOpacity = new Map<number, number>();

  for (const point of scene.points) {
    const matched = !hasActiveFilter || activeSet.has(point.packetIndex);
    if (matched) {
      highlightedPacketIndices.add(point.packetIndex);
      pointOpacity.set(point.packetIndex, highlightAlpha);
    } else {
      dimmedPacketIndices.add(point.packetIndex);
      pointOpacity.set(point.packetIndex, dimAlpha);
    }
  }

  return {
    hasActiveFilter,
    highlightedPacketIndices,
    dimmedPacketIndices,
    pointOpacity,
  };
}

/**
 * Compiles a display-filter expression via `web/src/filter/` and computes
 * the resulting {@link SceneFilterMask} for the given packets and graph.
 */
//bsq:future-use gofastercloud/wasmshark#5
export function evaluateAndComputeSceneMask(
  graph: ConstellationGraph,
  packets: readonly VizPacketInput[],
  filterExpr: string,
  compileOptions: CompileFilterOptions = {},
): {
  readonly ok: boolean;
  readonly diagnostics: readonly FilterDiagnostic[];
  readonly matchedPacketIndices: ReadonlySet<number>;
  readonly mask: SceneFilterMask;
} {
  const compiled = compileFilter(filterExpr, compileOptions);
  if (!compiled.ok) {
    const allIndices = new Set(packets.map((p) => p.index));
    return {
      ok: false,
      diagnostics: compiled.diagnostics,
      matchedPacketIndices: allIndices,
      mask: computeSceneFilterMask(graph, allIndices, { forceActive: false }),
    };
  }

  const matched = new Set<number>();
  for (const packet of packets) {
    if (compiled.predicate(packet)) {
      matched.add(packet.index);
    }
  }

  const isTrimmed = filterExpr.trim().length > 0;
  return {
    ok: true,
    diagnostics: [],
    matchedPacketIndices: matched,
    mask: computeSceneFilterMask(graph, matched, { forceActive: isTrimmed }),
  };
}
