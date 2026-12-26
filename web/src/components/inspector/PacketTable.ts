import type { TlsPostureValue } from '../../filter/index.ts';

/** Presentation row model for a single packet in {@link PacketTable}. */
export interface PacketRow {
  readonly index: number;
  readonly frameNumber?: number;
  readonly timestampSec: number;
  readonly srcIp: string;
  readonly dstIp: string;
  readonly srcPort?: number;
  readonly dstPort?: number;
  readonly protocol: string;
  readonly length: number;
  readonly info: string;
  readonly asnLabel?: string;
  readonly tlsPosture?: TlsPostureValue;
}

/** Computed virtualised window slice for a fixed-row-height table. */
export interface VirtualWindow {
  readonly start: number;
  readonly end: number;
  readonly offsetY: number;
  readonly totalHeight: number;
}

/** Configuration options for {@link createPacketTable}. */
export interface PacketTableOptions {
  readonly rows: readonly PacketRow[];
  readonly selectedIndex?: number | null;
  readonly rowHeight?: number;
  readonly viewportHeight?: number;
  readonly overscan?: number;
  readonly doc?: Document;
  readonly onSelect?: (row: PacketRow, index: number) => void;
}

/** Imperative handle returned by {@link createPacketTable}. */
export interface PacketTableHandle {
  readonly root: HTMLElement;
  setRows(rows: readonly PacketRow[]): void;
  setSelectedIndex(index: number | null): void;
  setScrollTop(scrollTop: number): void;
  scrollToIndex(index: number): void;
  getVisibleRange(): {
    readonly start: number;
    readonly end: number;
    readonly renderedCount: number;
  };
  dispose(): void;
}

const DEFAULT_ROW_HEIGHT = 28;
const DEFAULT_VIEWPORT_HEIGHT = 420;
const DEFAULT_OVERSCAN = 8;

const POSTURE_LABELS: Record<TlsPostureValue, string> = {
  pqc: 'PQC',
  hybrid: 'Hybrid PQC',
  classical: 'Classical',
  legacy: 'Legacy',
  unknown: 'Unknown',
};

/**
 * Computes the half-open `[start, end)` row slice and vertical translation
 * offset for a fixed-row-height virtualised viewport.
 */
export function computeVisibleWindow(
  totalRows: number,
  scrollTop: number,
  viewportHeight: number,
  rowHeight: number,
  overscan: number,
): VirtualWindow {
  if (totalRows <= 0 || rowHeight <= 0) {
    return { start: 0, end: 0, offsetY: 0, totalHeight: 0 };
  }

  const safeScrollTop = Math.max(0, scrollTop);
  const safeViewport = Math.max(0, viewportHeight);
  const safeOverscan = Math.max(0, Math.floor(overscan));

  const totalHeight = totalRows * rowHeight;
  const firstVisible = Math.floor(safeScrollTop / rowHeight);
  const visibleCount = Math.ceil(safeViewport / rowHeight);

  const start = Math.max(0, firstVisible - safeOverscan);
  const end = Math.min(totalRows, firstVisible + visibleCount + safeOverscan);
  const offsetY = start * rowHeight;

  return { start, end, offsetY, totalHeight };
}

function formatEndpoint(ip: string, port?: number): string {
  if (port === undefined) {
    return ip;
  }
  return ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`;
}

function formatTimestamp(tsSec: number): string {
  return tsSec.toFixed(6);
}

function formatRelativeTimestamp(
  tsSec: number,
  baseTimestampSec: number,
): string {
  const delta = tsSec - baseTimestampSec;
  if (!Number.isFinite(delta)) {
    return formatTimestamp(tsSec);
  }
  const fixed = Math.abs(delta).toFixed(6);
  if (fixed === '0.000000' || delta >= 0) {
    return `+${fixed}s`;
  }
  return `-${fixed}s`;
}

const ANOMALY_INFO_PATTERN = /\b(?:RST|NXDOMAIN|Alert|Retransmission)\b/i;

function isAnomalyRow(row: PacketRow): boolean {
  return row.tlsPosture === 'legacy' || ANOMALY_INFO_PATTERN.test(row.info);
}

function normalizeToken(value: string): string {
  return value.trim().toLowerCase().replace(/[^a-z0-9_-]/g, '');
}

/**
 * Creates a lightweight, viewport-virtualised fixed-row-height packet table
 * capable of smooth 60fps scrolling over 100,000+ packet rows.
 */
export function createPacketTable(
  container: HTMLElement,
  options: PacketTableOptions,
): PacketTableHandle {
  const doc = options.doc ?? document;
  const rowHeight = Math.max(1, options.rowHeight ?? DEFAULT_ROW_HEIGHT);
  const viewportHeight = Math.max(
    rowHeight,
    options.viewportHeight ?? DEFAULT_VIEWPORT_HEIGHT,
  );
  const overscan = options.overscan ?? DEFAULT_OVERSCAN;

  let rows: readonly PacketRow[] = options.rows;
  let selectedIndex: number | null = options.selectedIndex ?? null;
  let scrollTop = 0;
  let renderedWindow: VirtualWindow = {
    start: 0,
    end: 0,
    offsetY: 0,
    totalHeight: 0,
  };
  let rafId: number | null = null;
  let disposed = false;

  const root = doc.createElement('section');
  root.className = 'inspector-packet-table';
  root.setAttribute('aria-label', 'Packet list');

  const inner = doc.createElement('div');
  inner.className = 'packet-table-inner';

  const header = doc.createElement('div');
  header.className = 'packet-table-header';
  header.setAttribute('role', 'row');
  for (const [colKey, label] of [
    ['no', 'No.'],
    ['time', 'Time'],
    ['src', 'Source'],
    ['dst', 'Destination'],
    ['proto', 'Protocol'],
    ['asn', 'ASN / Network'],
    ['posture', 'TLS Posture'],
    ['len', 'Length'],
    ['info', 'Info'],
  ] as const) {
    const cell = doc.createElement('span');
    cell.className = `packet-table-header-cell packet-table-header-cell--${colKey}`;
    cell.setAttribute('role', 'columnheader');
    cell.textContent = label;
    header.append(cell);
  }

  const viewport = doc.createElement('div');
  viewport.className = 'packet-table-viewport';
  viewport.tabIndex = 0;
  viewport.setAttribute('role', 'grid');
  viewport.setAttribute('aria-label', 'Packets');
  viewport.style.height = `${viewportHeight}px`;
  viewport.style.overflowY = 'auto';
  viewport.style.overflowX = 'hidden';
  viewport.style.position = 'relative';

  const spacer = doc.createElement('div');
  spacer.className = 'packet-table-spacer';
  spacer.style.position = 'relative';
  spacer.style.width = '100%';

  const rowsLayer = doc.createElement('div');
  rowsLayer.className = 'packet-table-rows';
  rowsLayer.style.position = 'absolute';
  rowsLayer.style.top = '0';
  rowsLayer.style.left = '0';
  rowsLayer.style.right = '0';

  spacer.append(rowsLayer);
  viewport.append(spacer);
  inner.append(header, viewport);
  root.append(inner);
  container.append(root);

  const createRowElement = (
    row: PacketRow,
    rowIndex: number,
    baseTimestampSec: number,
  ): HTMLElement => {
    const protoLower = normalizeToken(row.protocol);
    const rowEl = doc.createElement('div');
    rowEl.className = `packet-row ${rowIndex % 2 === 0 ? 'packet-row--even' : 'packet-row--odd'}`;
    if (protoLower.length > 0) {
      rowEl.classList.add(`packet-row--proto-${protoLower}`);
    }
    if (isAnomalyRow(row)) {
      rowEl.classList.add('packet-row--anomaly');
    }
    if (selectedIndex === rowIndex) {
      rowEl.classList.add('packet-row--selected');
    }
    rowEl.setAttribute('role', 'row');
    rowEl.setAttribute('aria-rowindex', String(rowIndex + 1));
    rowEl.setAttribute('aria-selected', String(selectedIndex === rowIndex));
    rowEl.dataset.index = String(rowIndex);
    rowEl.style.height = `${rowHeight}px`;

    const frameCell = doc.createElement('span');
    frameCell.className = 'packet-cell packet-cell--no';
    frameCell.textContent = String(row.frameNumber ?? row.index + 1);

    const timeCell = doc.createElement('span');
    timeCell.className = 'packet-cell packet-cell--time';
    timeCell.textContent = formatRelativeTimestamp(
      row.timestampSec,
      baseTimestampSec,
    );
    timeCell.title = formatTimestamp(row.timestampSec);

    const srcCell = doc.createElement('span');
    srcCell.className = 'packet-cell packet-cell--src';
    srcCell.textContent = formatEndpoint(row.srcIp, row.srcPort);

    const dstCell = doc.createElement('span');
    dstCell.className = 'packet-cell packet-cell--dst';
    dstCell.textContent = formatEndpoint(row.dstIp, row.dstPort);

    const protoCell = doc.createElement('span');
    protoCell.className = 'packet-cell packet-cell--proto';
    const protoBadge = doc.createElement('span');
    protoBadge.className = protoLower.length > 0
      ? `proto-badge proto-badge--${protoLower}`
      : 'proto-badge';
    protoBadge.textContent = row.protocol.toUpperCase();
    protoCell.append(protoBadge);

    const asnCell = doc.createElement('span');
    asnCell.className = 'packet-cell packet-cell--asn';
    if (row.asnLabel !== undefined && row.asnLabel.length > 0) {
      const asnBadge = doc.createElement('span');
      asnBadge.className = 'asn-badge';
      asnBadge.textContent = row.asnLabel;
      asnCell.append(asnBadge);
    } else {
      asnCell.classList.add('packet-cell--muted');
      asnCell.textContent = '—';
    }

    const postureCell = doc.createElement('span');
    postureCell.className = 'packet-cell packet-cell--posture';
    if (row.tlsPosture !== undefined) {
      const pqcBadge = doc.createElement('span');
      pqcBadge.className = `pqc-badge pqc-badge--${row.tlsPosture}`;
      pqcBadge.dataset.posture = row.tlsPosture;
      pqcBadge.textContent = POSTURE_LABELS[row.tlsPosture];
      postureCell.append(pqcBadge);
    } else {
      postureCell.classList.add('packet-cell--muted');
      postureCell.textContent = '—';
    }

    const lenCell = doc.createElement('span');
    lenCell.className = 'packet-cell packet-cell--len';
    lenCell.textContent = String(row.length);

    const infoCell = doc.createElement('span');
    infoCell.className = 'packet-cell packet-cell--info';
    infoCell.textContent = row.info;

    rowEl.append(
      frameCell,
      timeCell,
      srcCell,
      dstCell,
      protoCell,
      asnCell,
      postureCell,
      lenCell,
      infoCell,
    );

    rowEl.addEventListener('click', () => {
      if (disposed) {
        return;
      }
      selectedIndex = rowIndex;
      renderVisibleWindow();
      options.onSelect?.(row, rowIndex);
    });

    return rowEl;
  };

  const renderVisibleWindow = (): void => {
    renderedWindow = computeVisibleWindow(
      rows.length,
      scrollTop,
      viewportHeight,
      rowHeight,
      overscan,
    );

    viewport.setAttribute('aria-rowcount', String(rows.length));
    spacer.style.height = `${renderedWindow.totalHeight}px`;
    rowsLayer.style.transform = `translateY(${renderedWindow.offsetY}px)`;

    const baseTimestampSec = rows[0]?.timestampSec ?? 0;
    const visibleElements: HTMLElement[] = [];
    for (let i = renderedWindow.start; i < renderedWindow.end; i += 1) {
      const row = rows[i];
      if (row !== undefined) {
        visibleElements.push(createRowElement(row, i, baseTimestampSec));
      }
    }
    rowsLayer.replaceChildren(...visibleElements);
  };

  const scheduleRender = (): void => {
    if (typeof requestAnimationFrame === 'function') {
      if (rafId !== null) {
        return;
      }
      rafId = requestAnimationFrame(() => {
        rafId = null;
        if (!disposed) {
          renderVisibleWindow();
        }
      });
    } else {
      renderVisibleWindow();
    }
  };

  const onScroll = (): void => {
    if (disposed) {
      return;
    }
    scrollTop = viewport.scrollTop;
    scheduleRender();
  };

  const onKeyDown = (event: KeyboardEvent): void => {
    if (disposed || rows.length === 0) {
      return;
    }
    if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') {
      return;
    }
    event.preventDefault();
    const current = selectedIndex ?? -1;
    const next =
      event.key === 'ArrowDown'
        ? Math.min(rows.length - 1, current + 1)
        : Math.max(0, current - 1);
    const nextRow = rows[next];
    if (nextRow !== undefined) {
      selectedIndex = next;
      scrollToIndex(next);
      renderVisibleWindow();
      options.onSelect?.(nextRow, next);
    }
  };

  const scrollToIndex = (index: number): void => {
    if (rows.length === 0) {
      return;
    }
    const clamped = Math.max(0, Math.min(rows.length - 1, index));
    const rowTop = clamped * rowHeight;
    const rowBottom = rowTop + rowHeight;
    if (rowTop < scrollTop) {
      scrollTop = rowTop;
    } else if (rowBottom > scrollTop + viewportHeight) {
      scrollTop = rowBottom - viewportHeight;
    }
    viewport.scrollTop = scrollTop;
    renderVisibleWindow();
  };

  viewport.addEventListener('scroll', onScroll);
  viewport.addEventListener('keydown', onKeyDown);

  renderVisibleWindow();

  return {
    root,
    setRows: (nextRows: readonly PacketRow[]) => {
      if (disposed) {
        return;
      }
      rows = nextRows;
      if (selectedIndex !== null && selectedIndex >= rows.length) {
        selectedIndex = null;
      }
      scrollTop = Math.min(scrollTop, Math.max(0, rows.length * rowHeight - viewportHeight));
      viewport.scrollTop = scrollTop;
      renderVisibleWindow();
    },
    setSelectedIndex: (index: number | null) => {
      if (disposed) {
        return;
      }
      selectedIndex = index;
      renderVisibleWindow();
    },
    setScrollTop: (nextScrollTop: number) => {
      if (disposed) {
        return;
      }
      const maxScroll = Math.max(0, rows.length * rowHeight - viewportHeight);
      scrollTop = Math.max(0, Math.min(maxScroll, nextScrollTop));
      viewport.scrollTop = scrollTop;
      renderVisibleWindow();
    },
    scrollToIndex,
    getVisibleRange: () => ({
      start: renderedWindow.start,
      end: renderedWindow.end,
      renderedCount: renderedWindow.end - renderedWindow.start,
    }),
    dispose: () => {
      if (disposed) {
        return;
      }
      disposed = true;
      if (rafId !== null && typeof cancelAnimationFrame === 'function') {
        cancelAnimationFrame(rafId);
        rafId = null;
      }
      viewport.removeEventListener('scroll', onScroll);
      viewport.removeEventListener('keydown', onKeyDown);
      root.remove();
    },
  };
}
