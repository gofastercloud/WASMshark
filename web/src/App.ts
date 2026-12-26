import type { SessionSummaryInput } from './ai/classifier/index.ts';
import { LocalAiClient, type CaptureSummary } from './ai/runtime/index.ts';
import { AsnResolver } from './asn/index.ts';
import {
  createAiOptInControls,
  createSessionInsightPanel,
  type AiOptInControlsHandle,
  type SessionInsightPanelHandle,
} from './components/ai/index.ts';
import {
  createDissectionTree,
  createFilterBar,
  createHexViewer,
  createPacketTable,
  type DissectionNode,
  type PacketRow,
} from './components/inspector/index.ts';
import {
  createAsnImportControl,
  createPqcPostureBar,
  type AsnImportControlHandle,
  type PostureSessionRecord,
  type PqcPostureBarHandle,
} from './components/posture/index.ts';
import {
  createSessionStreamFollower,
  type SessionStreamData,
  type SessionStreamFollowerHandle,
} from './components/stream/index.ts';
import {
  compileFilter,
  type FilterableRecord,
  type TlsPostureValue,
} from './filter/index.ts';
import { createIntakeView, type IntakeViewHandle } from './intake/intakeView.ts';
import type { VizPacketInput } from './viz3d/model/types.ts';
import {
  createViz3dViewport,
  type Viz3dViewportHandle,
} from './viz3d/ui/Viz3dViewport.ts';
import type { WasmWorkerClient } from './worker/client.ts';
import { buildDatasetFromDissectedCapture } from './worker/datasetAdapter.ts';
import type { CaptureIndex } from './worker/types.ts';

/** Combined packet presentation, filterable attributes, dissection, and raw bytes. */
export interface WorkspacePacketRecord {
  readonly row: PacketRow;
  readonly filterRecord: FilterableRecord;
  readonly sessionId?: string;
  readonly dissection: readonly DissectionNode[];
  readonly bytes: Uint8Array;
}

/** Complete decoded dataset bound to the WASMshark inspector workspace. */
export interface WorkspaceDataset {
  readonly packets: readonly WorkspacePacketRecord[];
  readonly streams: readonly SessionStreamData[];
}

/** Configuration options for {@link createApp}. */
export interface AppOptions {
  readonly client?: Pick<WasmWorkerClient, 'parseCapture'> &
    Partial<Pick<WasmWorkerClient, 'dissectCapture'>>;
  readonly aiClient?: LocalAiClient;
  readonly initialDataset?: WorkspaceDataset;
  readonly asnResolver?: AsnResolver;
  readonly doc?: Document;
}

/** Imperative handle for the full WASMshark inspector workspace. */
export interface AppHandle {
  readonly root: HTMLElement;
  readonly asnResolver: AsnResolver;
  readonly postureBar: PqcPostureBarHandle;
  readonly asnControl: AsnImportControlHandle;
  readonly streamFollower: SessionStreamFollowerHandle;
  readonly viz3dViewport: Viz3dViewportHandle;
  readonly aiControls: AiOptInControlsHandle;
  readonly insightPanel: SessionInsightPanelHandle;
  setDataset(dataset: WorkspaceDataset): void;
  applyFilter(expr: string): void;
  selectPacket(index: number | null): void;
  getFilteredPackets(): readonly WorkspacePacketRecord[];
  dispose(): void;
}

function formatAsnAnnotation(
  ip: string,
  resolver: AsnResolver,
): string | undefined {
  if (!ip) {
    return undefined;
  }
  const hit = resolver.lookup(ip);
  if (!hit) {
    return undefined;
  }
  const asnPart = hit.asn ?? hit.networkClass;
  return hit.org ? `${asnPart} ${hit.org}` : asnPart;
}

function resolveRowAsnLabel(
  record: WorkspacePacketRecord,
  resolver: AsnResolver,
): string | undefined {
  return (
    formatAsnAnnotation(record.row.dstIp, resolver) ??
    formatAsnAnnotation(record.row.srcIp, resolver) ??
    record.row.asnLabel
  );
}

/**
 * Converts a parsed {@link CaptureIndex} into baseline workspace packet rows
 * when full L2-L7 dissection is not yet attached.
 */
export function buildDatasetFromCaptureIndex(
  index: CaptureIndex,
): WorkspaceDataset {
  const packets: WorkspacePacketRecord[] = index.packets.map((pkt) => {
    const timestampSec = pkt.tsSec + pkt.tsNsec / 1_000_000_000;
    const sessionId = `frame-${pkt.index + 1}`;
    const row: PacketRow = {
      index: pkt.index,
      frameNumber: pkt.index + 1,
      timestampSec,
      srcIp: '0.0.0.0',
      dstIp: '0.0.0.0',
      protocol: index.format.toUpperCase(),
      length: pkt.capLen,
      info: `Frame ${pkt.index + 1} (${pkt.capLen} bytes, linktype ${pkt.linkType})`,
    };
    const dissection: readonly DissectionNode[] = [
      {
        id: `frame-${pkt.index}`,
        label: `Frame ${pkt.index + 1}`,
        value: `${pkt.capLen} bytes on wire (${pkt.origLen} orig)`,
        layer: 'frame',
        offset: 0,
        length: pkt.capLen,
      },
    ];
    return {
      row,
      filterRecord: {
        session: sessionId,
        proto: index.format,
      },
      sessionId,
      dissection,
      bytes: new Uint8Array(0),
    };
  });

  return { packets, streams: [] };
}

function extractPostureSessions(
  records: readonly WorkspacePacketRecord[],
  streamById: ReadonlyMap<string, SessionStreamData>,
): PostureSessionRecord[] {
  const sessions: PostureSessionRecord[] = [];
  for (const record of records) {
    const sessionId =
      record.sessionId ??
      (record.filterRecord.session !== undefined
        ? String(record.filterRecord.session)
        : undefined);
    if (!sessionId) {
      continue;
    }

    const streamTls = streamById.get(sessionId)?.tls;
    const posture = (record.filterRecord.tlsPosture ??
      record.row.tlsPosture ??
      streamTls?.posture) as TlsPostureValue | undefined;
    if (!posture) {
      continue;
    }

    sessions.push({
      sessionId,
      tlsPosture: posture,
      ja4: record.filterRecord.tlsJa4 ?? streamTls?.ja4,
      sni: record.filterRecord.tlsSni ?? streamTls?.sni,
      tlsVersion: record.filterRecord.tlsVersion ?? streamTls?.version,
    });
  }
  return sessions;
}

function getPacketSessionId(
  record: WorkspacePacketRecord,
): string | undefined {
  return (
    record.sessionId ??
    (record.filterRecord.session !== undefined
      ? String(record.filterRecord.session)
      : undefined)
  );
}

function buildPacketsBySessionMap(
  packets: readonly WorkspacePacketRecord[],
): Map<string, WorkspacePacketRecord[]> {
  const map = new Map<string, WorkspacePacketRecord[]>();
  for (const pkt of packets) {
    const sid = getPacketSessionId(pkt);
    if (!sid) {
      continue;
    }
    let list = map.get(sid);
    if (!list) {
      list = [];
      map.set(sid, list);
    }
    list.push(pkt);
  }
  return map;
}

function firstDefined<T>(
  packets: readonly WorkspacePacketRecord[],
  select: (pkt: WorkspacePacketRecord) => T | undefined,
): T | undefined {
  for (const pkt of packets) {
    const value = select(pkt);
    if (value !== undefined) {
      return value;
    }
  }
  return undefined;
}

function buildPacketSessionSummaryInput(
  matched: WorkspacePacketRecord,
  sessionPackets: readonly WorkspacePacketRecord[],
  stream: SessionStreamData | null,
  asnResolver: AsnResolver,
): SessionSummaryInput {
  const sessionId = getPacketSessionId(matched) ?? `frame-${matched.row.frameNumber}`;
  let byteCount = 0;
  let retransmitCount = 0;
  let resetCount = 0;
  let nxdomainCount = 0;
  for (const pkt of sessionPackets) {
    byteCount += pkt.row.length;
    if (pkt.filterRecord.tcpRetransmit === true) {
      retransmitCount += 1;
    }
    if (pkt.filterRecord.tcpFlagsRst === true) {
      resetCount += 1;
    }
    const pktRcode = pkt.filterRecord.dnsRcode;
    if (
      pktRcode !== undefined &&
      (String(pktRcode).toUpperCase() === 'NXDOMAIN' || String(pktRcode) === '3')
    ) {
      nxdomainCount += 1;
    }
  }
  const hasRetransmit = retransmitCount > 0;
  const hasReset = resetCount > 0;

  const tlsVersion =
    stream?.tls?.version ??
    firstDefined(sessionPackets, (p) => p.filterRecord.tlsVersion);
  const tlsPosture =
    stream?.tls?.posture ??
    firstDefined(
      sessionPackets,
      (p) => p.filterRecord.tlsPosture ?? p.row.tlsPosture,
    );
  const sni =
    stream?.tls?.sni ??
    firstDefined(sessionPackets, (p) => p.filterRecord.tlsSni);
  const ja4 =
    stream?.tls?.ja4 ??
    firstDefined(sessionPackets, (p) => p.filterRecord.tlsJa4);
  const dnsQname =
    matched.filterRecord.dnsQname ??
    firstDefined(sessionPackets, (p) => p.filterRecord.dnsQname);
  const dnsRcode =
    matched.filterRecord.dnsRcode ??
    firstDefined(sessionPackets, (p) => p.filterRecord.dnsRcode);

  const dstHit = matched.row.dstIp
    ? asnResolver.lookup(matched.row.dstIp)
    : undefined;
  const srcHit = matched.row.srcIp
    ? asnResolver.lookup(matched.row.srcIp)
    : undefined;
  const asn =
    dstHit?.asn ??
    dstHit?.networkClass ??
    srcHit?.asn ??
    srcHit?.networkClass ??
    matched.filterRecord.asnDst ??
    matched.filterRecord.asnSrc;
  const asnOrg =
    dstHit?.org ??
    srcHit?.org ??
    matched.filterRecord.asnOrgDst ??
    matched.filterRecord.asnOrgSrc;

  const anomalyFlags: string[] = [];
  if (hasRetransmit) {
    anomalyFlags.push('tcp_retransmit');
  }
  if (hasReset) {
    anomalyFlags.push('tcp_rst');
  }
  if (
    nxdomainCount > 0 ||
    (dnsRcode !== undefined &&
      (String(dnsRcode).toUpperCase() === 'NXDOMAIN' || String(dnsRcode) === '3'))
  ) {
    anomalyFlags.push('nxdomain');
  }

  return {
    sessionId,
    protocol: stream?.protocol ?? matched.row.protocol,
    srcPort: matched.row.srcPort ?? matched.filterRecord.srcPort,
    dstPort: matched.row.dstPort ?? matched.filterRecord.dstPort,
    clientEndpoint: stream?.clientEndpoint,
    serverEndpoint: stream?.serverEndpoint,
    sni,
    alpn: stream?.tls?.alpn,
    tlsVersion,
    tlsPosture,
    pqcKeyExchange: stream?.tls?.pqcKeyExchange,
    ja4,
    asn,
    asnOrg,
    dnsQname,
    dnsRcode,
    packetCount: sessionPackets.length,
    byteCount,
    hasRetransmit,
    hasReset,
    retransmitCount,
    resetCount,
    nxdomainCount,
    anomalyFlags,
  };
}

function buildAggregateCaptureSummary(
  dataset: WorkspaceDataset,
  streamById: ReadonlyMap<string, SessionStreamData>,
  packetsBySessionId: ReadonlyMap<string, WorkspacePacketRecord[]>,
  asnResolver: AsnResolver,
): CaptureSummary {
  let totalBytes = 0;
  const protocolCounts: Record<string, number> = {};
  const sniCounts = new Map<string, number>();
  const asnCounts = new Map<string, number>();

  for (const pkt of dataset.packets) {
    totalBytes += pkt.row.length;
    const proto = (pkt.row.protocol || 'UNKNOWN').toLowerCase();
    protocolCounts[proto] = (protocolCounts[proto] ?? 0) + 1;

    const sni = pkt.filterRecord.tlsSni;
    if (sni) {
      sniCounts.set(sni, (sniCounts.get(sni) ?? 0) + 1);
    }

    const dstAsn = pkt.row.dstIp ? asnResolver.lookup(pkt.row.dstIp)?.asn : undefined;
    const srcAsn = pkt.row.srcIp ? asnResolver.lookup(pkt.row.srcIp)?.asn : undefined;
    const asn = dstAsn ?? srcAsn ?? pkt.filterRecord.asnDst ?? pkt.filterRecord.asnSrc;
    if (asn) {
      asnCounts.set(asn, (asnCounts.get(asn) ?? 0) + 1);
    }
  }

  const postureCounts = {
    pqc: 0,
    hybrid: 0,
    classical: 0,
    legacy: 0,
    unknown: 0,
  };
  let retransmitSessions = 0;
  let resetSessions = 0;
  let nxdomainSessions = 0;

  for (const [sid, sessionPackets] of packetsBySessionId) {
    const stream = streamById.get(sid);
    const posture = (stream?.tls?.posture ??
      firstDefined(
        sessionPackets,
        (p) => p.filterRecord.tlsPosture ?? p.row.tlsPosture,
      )) as TlsPostureValue | undefined;
    if (posture === 'pqc') postureCounts.pqc += 1;
    else if (posture === 'hybrid') postureCounts.hybrid += 1;
    else if (posture === 'classical') postureCounts.classical += 1;
    else if (posture === 'legacy') postureCounts.legacy += 1;
    else postureCounts.unknown += 1;

    if (sessionPackets.some((p) => p.filterRecord.tcpRetransmit === true)) {
      retransmitSessions += 1;
    }
    if (sessionPackets.some((p) => p.filterRecord.tcpFlagsRst === true)) {
      resetSessions += 1;
    }
    if (
      sessionPackets.some((p) => {
        const rcode = p.filterRecord.dnsRcode;
        return (
          rcode !== undefined &&
          (String(rcode).toUpperCase() === 'NXDOMAIN' || String(rcode) === '3')
        );
      })
    ) {
      nxdomainSessions += 1;
    }
  }

  const topSni = [...sniCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .map(([sni]) => sni);
  const topAsns = [...asnCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5)
    .map(([asn]) => asn);

  return {
    totalPackets: dataset.packets.length,
    totalBytes,
    sessionCount: packetsBySessionId.size,
    protocolCounts,
    postureCounts,
    anomalyCounts: {
      retransmitSessions,
      resetSessions,
      nxdomainSessions,
    },
    ...(topSni.length > 0 ? { topSni } : {}),
    ...(topAsns.length > 0 ? { topAsns } : {}),
  };
}

function toVizPacketInputs(
  records: readonly WorkspacePacketRecord[],
  asnResolver: AsnResolver,
): VizPacketInput[] {
  return records.map((pkt) => {
    const srcHit = pkt.row.srcIp ? asnResolver.lookup(pkt.row.srcIp) : undefined;
    const dstHit = pkt.row.dstIp ? asnResolver.lookup(pkt.row.dstIp) : undefined;
    return {
      ...pkt.filterRecord,
      index: pkt.row.index,
      timestampSec: pkt.row.timestampSec,
      length: pkt.row.length,
      srcIp: pkt.row.srcIp,
      dstIp: pkt.row.dstIp,
      protocol: pkt.row.protocol,
      sessionId: pkt.sessionId,
      ipSrc: pkt.filterRecord.ipSrc ?? pkt.row.srcIp,
      ipDst: pkt.filterRecord.ipDst ?? pkt.row.dstIp,
      proto: pkt.filterRecord.proto ?? pkt.row.protocol.toLowerCase(),
      asnSrc: pkt.filterRecord.asnSrc ?? srcHit?.asn ?? undefined,
      asnOrgSrc: pkt.filterRecord.asnOrgSrc ?? srcHit?.org,
      networkClassSrc: srcHit?.networkClass,
      asnDst: pkt.filterRecord.asnDst ?? dstHit?.asn ?? undefined,
      asnOrgDst: pkt.filterRecord.asnOrgDst ?? dstHit?.org,
      networkClassDst: dstHit?.networkClass,
    };
  });
}

/**
 * Wires PqcPostureBar, AsnImportControl, FilterBar, PacketTable, DissectionTree,
 * HexViewer, SessionStreamFollower, and optional Capture Intake into a single
 * dark-room inspector workspace.
 */
export function createApp(
  container: HTMLElement,
  options: AppOptions = {},
): AppHandle {
  const doc = options.doc ?? document;
  const asnResolver = options.asnResolver ?? new AsnResolver();
  const aiClient = options.aiClient ?? new LocalAiClient();
  let disposed = false;

  let dataset: WorkspaceDataset = options.initialDataset ?? {
    packets: [],
    streams: [],
  };
  let streamById = new Map<string, SessionStreamData>(
    dataset.streams.map((s) => [s.sessionId, s]),
  );
  let packetsBySessionId = buildPacketsBySessionMap(dataset.packets);
  let activeFilterExpr = '';
  let filteredPackets: WorkspacePacketRecord[] = [...dataset.packets];
  let selectedPacketIndex: number | null = null;

  const root = doc.createElement('main');
  root.className = 'app-shell workspace-shell';

  const header = doc.createElement('header');
  header.className = 'app-header workspace-header';

  const brand = doc.createElement('div');
  brand.className = 'workspace-brand';

  const logo = doc.createElement('img');
  logo.className = 'app-logo';
  logo.setAttribute('src', '/wasmshark-logo.png');
  logo.setAttribute('alt', '');
  logo.setAttribute('width', '36');
  logo.setAttribute('height', '36');

  const brandText = doc.createElement('div');
  brandText.className = 'workspace-brand-text';

  const heading = doc.createElement('h1');
  heading.className = 'app-title';
  heading.textContent = 'WASMshark';

  const subtitle = doc.createElement('p');
  subtitle.className = 'app-subtitle';
  subtitle.textContent =
    'Offline packet & PQC TLS inspector — 100% client-side WASM.';

  brandText.append(heading, subtitle);
  brand.append(logo, brandText);

  const asnHost = doc.createElement('div');
  asnHost.className = 'workspace-asn-host';

  header.append(brand, asnHost);

  const intakeHost = doc.createElement('div');
  intakeHost.className = 'workspace-intake-host';

  const postureHost = doc.createElement('div');
  postureHost.className = 'workspace-posture-host';

  const aiControlsHost = doc.createElement('div');
  aiControlsHost.className = 'workspace-ai-host';

  const viz3dHost = doc.createElement('div');
  viz3dHost.className = 'workspace-viz3d-host';

  const filterHost = doc.createElement('div');
  filterHost.className = 'workspace-filter-host';

  const tableHost = doc.createElement('div');
  tableHost.className = 'workspace-table-host';

  const detailGrid = doc.createElement('section');
  detailGrid.className = 'workspace-detail-grid';

  const treeHost = doc.createElement('div');
  treeHost.className = 'workspace-tree-host';

  const hexHost = doc.createElement('div');
  hexHost.className = 'workspace-hex-host';

  const streamHost = doc.createElement('div');
  streamHost.className = 'workspace-stream-host';

  const insightHost = doc.createElement('div');
  insightHost.className = 'workspace-insight-host';

  detailGrid.append(treeHost, hexHost, streamHost, insightHost);
  root.append(
    header,
    intakeHost,
    postureHost,
    aiControlsHost,
    viz3dHost,
    filterHost,
    tableHost,
    detailGrid,
  );
  container.replaceChildren(root);

  const selectPacket = (index: number | null): void => {
    if (disposed) {
      return;
    }
    selectedPacketIndex = index;
    packetTable.setSelectedIndex(index);

    const matched =
      index === null
        ? undefined
        : filteredPackets.find((p) => p.row.index === index);

    if (!matched) {
      dissectionTree.setNodes([]);
      dissectionTree.setSelectedId(null);
      hexViewer.setBytes(new Uint8Array(0));
      hexViewer.setDissectionNodes([]);
      hexViewer.setHighlightRange(null);
      streamFollower.setSession(null);
      void insightPanel.setSession(null);
      return;
    }

    dissectionTree.setNodes(matched.dissection);
    dissectionTree.setSelectedId(null);
    hexViewer.setBytes(matched.bytes);
    hexViewer.setDissectionNodes(matched.dissection);
    hexViewer.setHighlightRange(null);

    const sessionId = getPacketSessionId(matched);
    const stream = sessionId ? (streamById.get(sessionId) ?? null) : null;
    streamFollower.setSession(stream);
    const sessionPackets = sessionId
      ? (packetsBySessionId.get(sessionId) ?? [matched])
      : [matched];
    void insightPanel.setSession(
      buildPacketSessionSummaryInput(
        matched,
        sessionPackets,
        stream,
        asnResolver,
      ),
    );
  };

  const recomputeView = (): void => {
    if (disposed) {
      return;
    }
    const trimmed = activeFilterExpr.trim();
    if (trimmed.length === 0) {
      filteredPackets = [...dataset.packets];
    } else {
      const compiled = compileFilter(trimmed, { asnResolver });
      filteredPackets = compiled.ok
        ? dataset.packets.filter((pkt) => compiled.predicate(pkt.filterRecord))
        : [...dataset.packets];
    }

    const annotatedRows: PacketRow[] = filteredPackets.map((pkt) => {
      const asnLabel = resolveRowAsnLabel(pkt, asnResolver);
      return asnLabel !== pkt.row.asnLabel
        ? { ...pkt.row, asnLabel }
        : pkt.row;
    });

    packetTable.setRows(annotatedRows);
    postureBar.setSessions(extractPostureSessions(filteredPackets, streamById));
    viz3dViewport.applyDisplayFilter(activeFilterExpr);

    if (
      selectedPacketIndex !== null &&
      !filteredPackets.some((p) => p.row.index === selectedPacketIndex)
    ) {
      selectPacket(null);
    }
  };

  const applyFilter = (expr: string): void => {
    if (disposed) {
      return;
    }
    activeFilterExpr = expr;
    if (filterBar.getState().value !== expr) {
      filterBar.setValue(expr);
    }
    recomputeView();
  };

  const asnControl = createAsnImportControl(asnHost, {
    resolver: asnResolver,
    doc,
    onChange: () => {
      viz3dViewport.setPackets(toVizPacketInputs(dataset.packets, asnResolver));
      recomputeView();
    },
  });

  const viz3dViewport = createViz3dViewport(viz3dHost, {
    packets: toVizPacketInputs(dataset.packets, asnResolver),
    asnResolver,
    doc,
    onFilterEmit: (expr) => {
      applyFilter(expr);
    },
  });

  const postureBar = createPqcPostureBar(postureHost, {
    sessions: [],
    doc,
    onFilterSelect: (expr) => {
      applyFilter(expr);
    },
  });

  const filterBar = createFilterBar(filterHost, {
    doc,
    onChange: (state) => {
      activeFilterExpr = state.value;
      if (state.ok) {
        recomputeView();
      }
    },
    onSubmit: (state) => {
      activeFilterExpr = state.value;
      if (state.ok) {
        recomputeView();
      }
    },
  });

  const packetTable = createPacketTable(tableHost, {
    rows: [],
    doc,
    onSelect: (row) => {
      selectPacket(row.index);
    },
  });

  const dissectionTree = createDissectionTree(treeHost, {
    nodes: [],
    doc,
    onSelect: (_node, range) => {
      hexViewer.setHighlightRange(range);
    },
  });

  const hexViewer = createHexViewer(hexHost, {
    bytes: new Uint8Array(0),
    doc,
    onByteClick: (_offset, matchedNode) => {
      dissectionTree.setSelectedId(matchedNode ? matchedNode.id : null);
      if (matchedNode) {
        hexViewer.setHighlightRange({
          offset: matchedNode.offset,
          length: matchedNode.length,
        });
      }
    },
  });

  const streamFollower = createSessionStreamFollower(streamHost, {
    session: null,
    doc,
    onFollowSession: (expr) => {
      applyFilter(expr);
    },
  });

  const aiControls = createAiOptInControls(aiControlsHost, {
    client: aiClient,
    doc,
  });

  const insightPanel = createSessionInsightPanel(insightHost, {
    client: aiClient,
    doc,
    captureSummary: buildAggregateCaptureSummary(
      dataset,
      streamById,
      packetsBySessionId,
      asnResolver,
    ),
    onApplyFilter: (expr) => {
      applyFilter(expr);
    },
  });

  let intakeView: IntakeViewHandle | null = null;
  if (options.client) {
    const hasDissect = typeof options.client.dissectCapture === 'function';
    intakeView = createIntakeView(intakeHost, {
      client: options.client,
      doc,
      ...(hasDissect
        ? {
            onDissected: (result) => {
              setDataset(buildDatasetFromDissectedCapture(result));
            },
          }
        : {
            onParsed: (result) => {
              setDataset(buildDatasetFromCaptureIndex(result));
            },
          }),
    });
  } else {
    intakeHost.hidden = true;
  }

  const setDataset = (nextDataset: WorkspaceDataset): void => {
    if (disposed) {
      return;
    }
    dataset = nextDataset;
    streamById = new Map(dataset.streams.map((s) => [s.sessionId, s]));
    packetsBySessionId = buildPacketsBySessionMap(dataset.packets);
    insightPanel.setCaptureSummary?.(
      buildAggregateCaptureSummary(
        dataset,
        streamById,
        packetsBySessionId,
        asnResolver,
      ),
    );
    selectPacket(null);
    viz3dViewport.setPackets(toVizPacketInputs(dataset.packets, asnResolver));
    recomputeView();
  };

  recomputeView();

  return {
    root,
    asnResolver,
    postureBar,
    asnControl,
    streamFollower,
    viz3dViewport,
    aiControls,
    insightPanel,
    setDataset,
    applyFilter,
    selectPacket,
    getFilteredPackets: () => filteredPackets,
    dispose: () => {
      if (disposed) {
        return;
      }
      disposed = true;
      intakeView?.dispose();
      aiControls.dispose();
      insightPanel.dispose();
      viz3dViewport.dispose();
      postureBar.dispose();
      asnControl.dispose();
      filterBar.dispose();
      packetTable.dispose();
      dissectionTree.dispose();
      hexViewer.dispose();
      streamFollower.dispose();
      root.remove();
    },
  };
}
