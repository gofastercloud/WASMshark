import { AsnResolver } from './asn/index.ts';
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
  readonly client?: Pick<WasmWorkerClient, 'parseCapture'>;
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
  let disposed = false;

  let dataset: WorkspaceDataset = options.initialDataset ?? {
    packets: [],
    streams: [],
  };
  let streamById = new Map<string, SessionStreamData>(
    dataset.streams.map((s) => [s.sessionId, s]),
  );
  let activeFilterExpr = '';
  let filteredPackets: WorkspacePacketRecord[] = [...dataset.packets];
  let selectedPacketIndex: number | null = null;

  const root = doc.createElement('main');
  root.className = 'app-shell workspace-shell';

  const header = doc.createElement('header');
  header.className = 'app-header workspace-header';

  const brand = doc.createElement('div');
  brand.className = 'workspace-brand';

  const heading = doc.createElement('h1');
  heading.className = 'app-title';
  heading.textContent = 'WASMshark';

  const subtitle = doc.createElement('p');
  subtitle.className = 'app-subtitle';
  subtitle.textContent =
    'Offline packet & PQC TLS inspector — 100% client-side WASM.';

  brand.append(heading, subtitle);

  const asnHost = doc.createElement('div');
  asnHost.className = 'workspace-asn-host';

  header.append(brand, asnHost);

  const intakeHost = doc.createElement('div');
  intakeHost.className = 'workspace-intake-host';

  const postureHost = doc.createElement('div');
  postureHost.className = 'workspace-posture-host';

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

  detailGrid.append(treeHost, hexHost, streamHost);
  root.append(
    header,
    intakeHost,
    postureHost,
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
      return;
    }

    dissectionTree.setNodes(matched.dissection);
    dissectionTree.setSelectedId(null);
    hexViewer.setBytes(matched.bytes);
    hexViewer.setDissectionNodes(matched.dissection);
    hexViewer.setHighlightRange(null);

    const sessionId =
      matched.sessionId ??
      (matched.filterRecord.session !== undefined
        ? String(matched.filterRecord.session)
        : undefined);
    streamFollower.setSession(
      sessionId ? (streamById.get(sessionId) ?? null) : null,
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

  let intakeView: IntakeViewHandle | null = null;
  if (options.client) {
    intakeView = createIntakeView(intakeHost, {
      client: options.client,
      doc,
      onParsed: (result) => {
        setDataset(buildDatasetFromCaptureIndex(result));
      },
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
