import {
  findDeepestNodeAtOffset,
  type ByteRange,
  type DissectionNode,
} from './DissectionTree.ts';
import { computeVisibleWindow, type VirtualWindow } from './PacketTable.ts';

/** Clamped half-open byte range `[start, end)` guaranteed within `[0, bufferLength]`. */
export interface ClampedByteRange {
  readonly start: number;
  readonly end: number;
}

/** Configuration options for {@link createHexViewer}. */
export interface HexViewerOptions {
  readonly bytes: Uint8Array;
  readonly highlightRange?: ByteRange | null;
  readonly bytesPerRow?: number;
  readonly rowHeight?: number;
  readonly viewportHeight?: number;
  readonly overscan?: number;
  readonly dissectionNodes?: readonly DissectionNode[];
  readonly doc?: Document;
  readonly onByteClick?: (
    byteOffset: number,
    matchedNode: DissectionNode | null,
  ) => void;
}

/** Imperative handle returned by {@link createHexViewer}. */
export interface HexViewerHandle {
  readonly root: HTMLElement;
  setBytes(bytes: Uint8Array): void;
  setHighlightRange(range: ByteRange | null): void;
  setDissectionNodes(nodes: readonly DissectionNode[]): void;
  getClampedHighlight(): ClampedByteRange | null;
  getScrollTop(): number;
  dispose(): void;
}

const DEFAULT_BYTES_PER_ROW = 16;
const DEFAULT_ROW_HEIGHT = 22;
const DEFAULT_VIEWPORT_HEIGHT = 260;
const DEFAULT_OVERSCAN = 4;

/**
 * Safely clamps a `[offset, offset + length)` byte range to `[0, bufferLength]`.
 * Returns `null` when the range is empty, invalid, or completely outside bounds.
 */
export function clampByteRange(
  range: ByteRange | null | undefined,
  bufferLength: number,
): ClampedByteRange | null {
  if (
    range === null ||
    range === undefined ||
    bufferLength <= 0 ||
    !Number.isFinite(range.offset) ||
    !Number.isFinite(range.length) ||
    range.length <= 0
  ) {
    return null;
  }

  const rawStart = Math.floor(range.offset);
  const rawEnd = Math.floor(range.offset + range.length);

  const start = Math.max(0, Math.min(bufferLength, rawStart));
  const end = Math.max(0, Math.min(bufferLength, rawEnd));
  if (end <= start) {
    return null;
  }

  return { start, end };
}

function toHexByte(value: number): string {
  return value.toString(16).toUpperCase().padStart(2, '0');
}

function toHexOffset(offset: number): string {
  return offset.toString(16).toUpperCase().padStart(4, '0');
}

function isPrintableAscii(value: number): boolean {
  return value >= 0x20 && value <= 0x7e;
}

function toAsciiChar(value: number): string {
  return isPrintableAscii(value) ? String.fromCharCode(value) : '.';
}

function getHexByteClass(value: number): string {
  if (value === 0x00) {
    return 'hex-byte--zero';
  }
  return isPrintableAscii(value) ? 'hex-byte--printable' : 'hex-byte--control';
}

/**
 * Creates a synchronized offset / hex / ASCII viewer that highlights and scrolls
 * to selected dissection byte ranges and resolves byte clicks to the deepest
 * matching dissection field when `dissectionNodes` are provided.
 */
export function createHexViewer(
  container: HTMLElement,
  options: HexViewerOptions,
): HexViewerHandle {
  const doc = options.doc ?? document;
  const bytesPerRow = Math.max(1, options.bytesPerRow ?? DEFAULT_BYTES_PER_ROW);
  const rowHeight = Math.max(1, options.rowHeight ?? DEFAULT_ROW_HEIGHT);
  const viewportHeight = Math.max(
    rowHeight,
    options.viewportHeight ?? DEFAULT_VIEWPORT_HEIGHT,
  );
  const overscan = Math.max(0, options.overscan ?? DEFAULT_OVERSCAN);

  let bytes: Uint8Array = options.bytes;
  let dissectionNodes: readonly DissectionNode[] =
    options.dissectionNodes ?? [];
  let highlight: ClampedByteRange | null = clampByteRange(
    options.highlightRange,
    bytes.length,
  );
  let scrollTop = 0;
  let renderedWindow: VirtualWindow = {
    start: 0,
    end: 0,
    offsetY: 0,
    totalHeight: 0,
  };
  let rafId: number | null = null;
  let disposed = false;

  const renderedCells = new Map<
    number,
    { hex: HTMLElement; ascii: HTMLElement }
  >();

  const root = doc.createElement('section');
  root.className = 'inspector-hex-viewer';
  root.setAttribute('aria-label', 'Packet hex dump');

  const ruler = doc.createElement('div');
  ruler.className = 'hex-ruler';
  ruler.setAttribute('aria-hidden', 'true');

  const rulerOffset = doc.createElement('span');
  rulerOffset.className = 'hex-offset hex-ruler-offset';
  rulerOffset.textContent = 'OFFSET';

  const rulerBytes = doc.createElement('span');
  rulerBytes.className = 'hex-bytes hex-ruler-bytes';
  const midGapIndex = Math.floor(bytesPerRow / 2);
  for (let col = 0; col < bytesPerRow; col += 1) {
    const colHeader = doc.createElement('span');
    colHeader.className = 'hex-byte hex-ruler-byte';
    if (col === midGapIndex) {
      colHeader.classList.add('hex-byte--mid-gap');
    }
    colHeader.textContent = toHexByte(col);
    rulerBytes.append(colHeader);
  }

  const rulerAscii = doc.createElement('span');
  rulerAscii.className = 'hex-ascii hex-ruler-ascii';
  rulerAscii.textContent = 'ASCII';

  ruler.append(rulerOffset, rulerBytes, rulerAscii);

  const viewport = doc.createElement('div');
  viewport.className = 'hex-viewer-viewport';
  viewport.style.height = `${viewportHeight}px`;
  viewport.style.overflowY = 'auto';
  viewport.style.position = 'relative';

  const spacer = doc.createElement('div');
  spacer.className = 'hex-viewer-spacer';
  spacer.style.position = 'relative';
  spacer.style.width = '100%';

  const rowsContainer = doc.createElement('div');
  rowsContainer.className = 'hex-viewer-rows';
  rowsContainer.style.position = 'absolute';
  rowsContainer.style.top = '0';
  rowsContainer.style.left = '0';
  rowsContainer.style.right = '0';

  spacer.append(rowsContainer);
  viewport.append(spacer);
  root.append(ruler, viewport);
  container.append(root);

  const handleByteSelection = (byteOffset: number): void => {
    if (disposed || byteOffset < 0 || byteOffset >= bytes.length) {
      return;
    }
    const matched = findDeepestNodeAtOffset(dissectionNodes, byteOffset);
    options.onByteClick?.(byteOffset, matched);
  };

  const onRowsClick = (event: Event): void => {
    if (disposed) {
      return;
    }
    let node = event.target as HTMLElement | null;
    while (node !== null && node !== rowsContainer) {
      const offsetAttr = node.dataset?.offset;
      if (offsetAttr !== undefined) {
        const byteOffset = Number(offsetAttr);
        if (Number.isInteger(byteOffset)) {
          handleByteSelection(byteOffset);
        }
        return;
      }
      node = node.parentNode as HTMLElement | null;
    }
  };

  const setByteHighlighted = (byteOffset: number, active: boolean): void => {
    const cells = renderedCells.get(byteOffset);
    if (!cells) {
      return;
    }
    if (active) {
      cells.hex.classList.add('is-highlighted');
      cells.hex.dataset.highlighted = 'true';
      cells.ascii.classList.add('is-highlighted');
      cells.ascii.dataset.highlighted = 'true';
    } else {
      cells.hex.classList.remove('is-highlighted');
      delete cells.hex.dataset.highlighted;
      cells.ascii.classList.remove('is-highlighted');
      delete cells.ascii.dataset.highlighted;
    }
  };

  const updateHighlightClasses = (
    prev: ClampedByteRange | null,
    next: ClampedByteRange | null,
  ): void => {
    const visibleByteStart = renderedWindow.start * bytesPerRow;
    const visibleByteEnd = Math.min(
      bytes.length,
      renderedWindow.end * bytesPerRow,
    );

    if (prev !== null) {
      const start = Math.max(prev.start, visibleByteStart);
      const end = Math.min(prev.end, visibleByteEnd);
      for (let i = start; i < end; i += 1) {
        if (next === null || i < next.start || i >= next.end) {
          setByteHighlighted(i, false);
        }
      }
    }

    if (next !== null) {
      const start = Math.max(next.start, visibleByteStart);
      const end = Math.min(next.end, visibleByteEnd);
      for (let i = start; i < end; i += 1) {
        if (prev === null || i < prev.start || i >= prev.end) {
          setByteHighlighted(i, true);
        }
      }
    }
  };

  const renderVisibleWindow = (): void => {
    const totalRows = Math.ceil(bytes.length / bytesPerRow);
    renderedWindow = computeVisibleWindow(
      totalRows,
      scrollTop,
      viewportHeight,
      rowHeight,
      overscan,
    );

    spacer.style.height = `${renderedWindow.totalHeight}px`;
    rowsContainer.style.transform = `translateY(${renderedWindow.offsetY}px)`;
    renderedCells.clear();

    const rowElements: HTMLElement[] = [];
    for (let rowIdx = renderedWindow.start; rowIdx < renderedWindow.end; rowIdx += 1) {
      const rowOffset = rowIdx * bytesPerRow;
      const rowEl = doc.createElement('div');
      rowEl.className = rowIdx % 2 === 0 ? 'hex-row hex-row--even' : 'hex-row hex-row--odd';
      rowEl.dataset.rowOffset = String(rowOffset);
      rowEl.style.height = `${rowHeight}px`;

      const offsetCol = doc.createElement('span');
      offsetCol.className = 'hex-offset';
      offsetCol.textContent = toHexOffset(rowOffset);

      const hexCol = doc.createElement('span');
      hexCol.className = 'hex-bytes';

      const asciiCol = doc.createElement('span');
      asciiCol.className = 'hex-ascii';

      const rowEnd = Math.min(bytes.length, rowOffset + bytesPerRow);
      for (let i = rowOffset; i < rowEnd; i += 1) {
        const byteVal = bytes[i] ?? 0;
        const printable = isPrintableAscii(byteVal);
        const isHighlighted =
          highlight !== null && i >= highlight.start && i < highlight.end;

        const hexCell = doc.createElement('span');
        hexCell.className = `hex-byte ${getHexByteClass(byteVal)}`;
        if (i - rowOffset === midGapIndex) {
          hexCell.classList.add('hex-byte--mid-gap');
        }
        if (isHighlighted) {
          hexCell.classList.add('is-highlighted');
          hexCell.dataset.highlighted = 'true';
        }
        hexCell.dataset.offset = String(i);
        hexCell.textContent = toHexByte(byteVal);
        hexCol.append(hexCell);

        const asciiCell = doc.createElement('span');
        asciiCell.className = printable ? 'ascii-char' : 'ascii-char ascii-char--dot';
        if (isHighlighted) {
          asciiCell.classList.add('is-highlighted');
          asciiCell.dataset.highlighted = 'true';
        }
        asciiCell.dataset.offset = String(i);
        asciiCell.textContent = toAsciiChar(byteVal);
        asciiCol.append(asciiCell);

        renderedCells.set(i, { hex: hexCell, ascii: asciiCell });
      }

      rowEl.append(offsetCol, hexCol, asciiCol);
      rowElements.push(rowEl);
    }

    rowsContainer.replaceChildren(...rowElements);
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

  const scrollToHighlight = (): boolean => {
    if (highlight === null) {
      return false;
    }
    const startRow = Math.floor(highlight.start / bytesPerRow);
    const targetTop = startRow * rowHeight;
    const currentTop = viewport.scrollTop;
    if (targetTop < currentTop || targetTop + rowHeight > currentTop + viewportHeight) {
      scrollTop = targetTop;
      viewport.scrollTop = targetTop;
      return true;
    }
    return false;
  };

  viewport.addEventListener('scroll', onScroll);
  rowsContainer.addEventListener('click', onRowsClick);

  scrollToHighlight();
  renderVisibleWindow();

  return {
    root,
    setBytes: (nextBytes: Uint8Array) => {
      if (disposed) {
        return;
      }
      bytes = nextBytes;
      highlight = null;
      scrollTop = 0;
      viewport.scrollTop = 0;
      renderVisibleWindow();
    },
    setHighlightRange: (range: ByteRange | null) => {
      if (disposed) {
        return;
      }
      const prevHighlight = highlight;
      highlight = clampByteRange(range, bytes.length);
      const didScroll = scrollToHighlight();
      if (didScroll) {
        const nextWindow = computeVisibleWindow(
          Math.ceil(bytes.length / bytesPerRow),
          scrollTop,
          viewportHeight,
          rowHeight,
          overscan,
        );
        if (
          nextWindow.start !== renderedWindow.start ||
          nextWindow.end !== renderedWindow.end
        ) {
          renderVisibleWindow();
          return;
        }
      }
      updateHighlightClasses(prevHighlight, highlight);
    },
    setDissectionNodes: (nodes: readonly DissectionNode[]) => {
      if (disposed) {
        return;
      }
      dissectionNodes = nodes;
    },
    getClampedHighlight: () => highlight,
    getScrollTop: () => viewport.scrollTop,
    dispose: () => {
      if (disposed) {
        return;
      }
      disposed = true;
      viewport.removeEventListener('scroll', onScroll);
      rowsContainer.removeEventListener('click', onRowsClick);
      if (rafId !== null && typeof cancelAnimationFrame === 'function') {
        cancelAnimationFrame(rafId);
        rafId = null;
      }
      renderedCells.clear();
      root.remove();
    },
  };
}
