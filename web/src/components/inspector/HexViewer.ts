import {
  findDeepestNodeAtOffset,
  type ByteRange,
  type DissectionNode,
} from './DissectionTree.ts';

/** Clamped half-open byte range `[start, end)` guaranteed within `[0, bufferLength]`. */
//bsq:future-use gofastercloud/wasmshark#4
export interface ClampedByteRange {
  readonly start: number;
  readonly end: number;
}

/** Configuration options for {@link createHexViewer}. */
//bsq:future-use gofastercloud/wasmshark#4
export interface HexViewerOptions {
  readonly bytes: Uint8Array;
  readonly highlightRange?: ByteRange | null;
  readonly bytesPerRow?: number;
  readonly rowHeight?: number;
  readonly viewportHeight?: number;
  readonly dissectionNodes?: readonly DissectionNode[];
  readonly doc?: Document;
  readonly onByteClick?: (
    byteOffset: number,
    matchedNode: DissectionNode | null,
  ) => void;
}

/** Imperative handle returned by {@link createHexViewer}. */
//bsq:future-use gofastercloud/wasmshark#4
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

/**
 * Safely clamps a `[offset, offset + length)` byte range to `[0, bufferLength]`.
 * Returns `null` when the range is empty, invalid, or completely outside bounds.
 */
//bsq:future-use gofastercloud/wasmshark#4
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

function toAsciiChar(value: number): string {
  return value >= 0x20 && value <= 0x7e ? String.fromCharCode(value) : '.';
}

/**
 * Creates a synchronized offset / hex / ASCII viewer that highlights and scrolls
 * to selected dissection byte ranges and resolves byte clicks to the deepest
 * matching dissection field when `dissectionNodes` are provided.
 */
//bsq:future-use gofastercloud/wasmshark#4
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

  let bytes: Uint8Array = options.bytes;
  let dissectionNodes: readonly DissectionNode[] =
    options.dissectionNodes ?? [];
  let highlight: ClampedByteRange | null = clampByteRange(
    options.highlightRange,
    bytes.length,
  );
  let disposed = false;

  const root = doc.createElement('section');
  root.className = 'inspector-hex-viewer';
  root.setAttribute('aria-label', 'Packet hex dump');

  const viewport = doc.createElement('div');
  viewport.className = 'hex-viewer-viewport';
  viewport.style.height = `${viewportHeight}px`;
  viewport.style.overflowY = 'auto';

  const rowsContainer = doc.createElement('div');
  rowsContainer.className = 'hex-viewer-rows';

  viewport.append(rowsContainer);
  root.append(viewport);
  container.append(root);

  const handleByteSelection = (byteOffset: number): void => {
    if (disposed || byteOffset < 0 || byteOffset >= bytes.length) {
      return;
    }
    const matched = findDeepestNodeAtOffset(dissectionNodes, byteOffset);
    options.onByteClick?.(byteOffset, matched);
  };

  const render = (): void => {
    const rowElements: HTMLElement[] = [];
    const totalRows = Math.ceil(bytes.length / bytesPerRow);

    for (let rowIdx = 0; rowIdx < totalRows; rowIdx += 1) {
      const rowOffset = rowIdx * bytesPerRow;
      const rowEl = doc.createElement('div');
      rowEl.className = 'hex-row';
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
        const isHighlighted =
          highlight !== null && i >= highlight.start && i < highlight.end;

        const hexCell = doc.createElement('span');
        hexCell.className = 'hex-byte';
        if (i - rowOffset === Math.floor(bytesPerRow / 2)) {
          hexCell.classList.add('hex-byte--mid-gap');
        }
        if (isHighlighted) {
          hexCell.classList.add('is-highlighted');
          hexCell.dataset.highlighted = 'true';
        }
        hexCell.dataset.offset = String(i);
        hexCell.textContent = toHexByte(byteVal);
        hexCell.addEventListener('click', () => handleByteSelection(i));
        hexCol.append(hexCell);

        const asciiCell = doc.createElement('span');
        asciiCell.className = 'ascii-char';
        if (isHighlighted) {
          asciiCell.classList.add('is-highlighted');
          asciiCell.dataset.highlighted = 'true';
        }
        asciiCell.dataset.offset = String(i);
        asciiCell.textContent = toAsciiChar(byteVal);
        asciiCell.addEventListener('click', () => handleByteSelection(i));
        asciiCol.append(asciiCell);
      }

      rowEl.append(offsetCol, hexCol, asciiCol);
      rowElements.push(rowEl);
    }

    rowsContainer.replaceChildren(...rowElements);
  };

  const scrollToHighlight = (): void => {
    if (highlight === null) {
      return;
    }
    const startRow = Math.floor(highlight.start / bytesPerRow);
    const targetTop = startRow * rowHeight;
    const currentTop = viewport.scrollTop;
    if (targetTop < currentTop || targetTop + rowHeight > currentTop + viewportHeight) {
      viewport.scrollTop = targetTop;
    }
  };

  render();
  scrollToHighlight();

  return {
    root,
    setBytes: (nextBytes: Uint8Array) => {
      if (disposed) {
        return;
      }
      bytes = nextBytes;
      highlight = null;
      viewport.scrollTop = 0;
      render();
    },
    setHighlightRange: (range: ByteRange | null) => {
      if (disposed) {
        return;
      }
      highlight = clampByteRange(range, bytes.length);
      render();
      scrollToHighlight();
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
      root.remove();
    },
  };
}
