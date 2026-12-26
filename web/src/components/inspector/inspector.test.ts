import { describe, expect, it, vi } from 'vitest';
import {
  clampByteRange,
  computeVisibleWindow,
  createDissectionTree,
  createFilterBar,
  createHexViewer,
  createPacketTable,
  findDeepestNodeAtOffset,
  type DissectionNode,
  type PacketRow,
} from './index.ts';

type Listener = (event: unknown) => void;

class MockClassList {
  private readonly classes = new Set<string>();

  syncFromString(value: string): void {
    this.classes.clear();
    for (const part of value.split(/\s+/)) {
      if (part) {
        this.classes.add(part);
      }
    }
  }

  add(...tokens: string[]): void {
    for (const token of tokens) {
      this.classes.add(token);
    }
  }

  remove(...tokens: string[]): void {
    for (const token of tokens) {
      this.classes.delete(token);
    }
  }

  contains(token: string): boolean {
    return this.classes.has(token);
  }
}

class MockElement {
  readonly tagName: string;
  readonly children: MockElement[] = [];
  readonly attributes = new Map<string, string>();
  readonly listeners = new Map<string, Set<Listener>>();
  readonly classList = new MockClassList();
  readonly dataset: Record<string, string> = {};
  readonly style: Record<string, string> = {};

  private _className = '';
  private _textContent = '';

  hidden = false;
  disabled = false;
  tabIndex = -1;
  type = '';
  placeholder = '';
  title = '';
  value = '';
  scrollTop = 0;
  selectionStart: number | null = null;
  parentNode: MockElement | null = null;

  constructor(tagName: string) {
    this.tagName = tagName.toUpperCase();
  }

  get className(): string {
    return this._className;
  }

  set className(val: string) {
    this._className = val;
    this.classList.syncFromString(val);
  }

  get textContent(): string {
    if (this.children.length === 0) {
      return this._textContent;
    }
    return (
      this._textContent +
      this.children.map((child) => child.textContent).join('')
    );
  }

  set textContent(val: string) {
    this._textContent = val;
    this.children.length = 0;
  }

  setAttribute(name: string, value: string): void {
    this.attributes.set(name, value);
  }

  getAttribute(name: string): string | null {
    return this.attributes.get(name) ?? null;
  }

  append(...nodes: MockElement[]): void {
    for (const node of nodes) {
      node.parentNode = this;
      this.children.push(node);
    }
  }

  replaceChildren(...nodes: MockElement[]): void {
    for (const child of this.children) {
      child.parentNode = null;
    }
    this.children.length = 0;
    this.append(...nodes);
  }

  remove(): void {
    if (this.parentNode === null) {
      return;
    }
    const idx = this.parentNode.children.indexOf(this);
    if (idx >= 0) {
      this.parentNode.children.splice(idx, 1);
    }
    this.parentNode = null;
  }

  setSelectionRange(start: number, _end: number): void {
    this.selectionStart = start;
  }

  focus(): void {}

  addEventListener(type: string, listener: Listener): void {
    let set = this.listeners.get(type);
    if (!set) {
      set = new Set();
      this.listeners.set(type, set);
    }
    set.add(listener);
  }

  removeEventListener(type: string, listener: Listener): void {
    this.listeners.get(type)?.delete(listener);
  }

  dispatchEvent(event: Record<string, unknown>): void {
    const type = String(event.type);
    let propagationStopped = false;
    const fullEvent = {
      bubbles: false,
      preventDefault: () => {},
      stopPropagation: () => {
        propagationStopped = true;
      },
      ...event,
      target: event.target ?? this,
      currentTarget: this,
    };
    const set = this.listeners.get(type);
    if (set) {
      for (const listener of set) {
        listener(fullEvent);
      }
    }
    if (fullEvent.bubbles && !propagationStopped && this.parentNode !== null) {
      this.parentNode.dispatchEvent({
        ...fullEvent,
        currentTarget: this.parentNode,
      });
    }
  }

  click(): void {
    this.dispatchEvent({ type: 'click', bubbles: true });
  }

  querySelectorAll(selector: string): MockElement[] {
    const results: MockElement[] = [];
    const visit = (node: MockElement): void => {
      for (const child of node.children) {
        if (matchesSelector(child, selector)) {
          results.push(child);
        }
        visit(child);
      }
    };
    visit(this);
    return results;
  }

  querySelector(selector: string): MockElement | null {
    return this.querySelectorAll(selector)[0] ?? null;
  }
}

function matchesSelector(el: MockElement, selector: string): boolean {
  if (selector.startsWith('.')) {
    return el.classList.contains(selector.slice(1));
  }
  if (selector.startsWith('[') && selector.endsWith(']')) {
    const inner = selector.slice(1, -1);
    const eqIdx = inner.indexOf('=');
    if (eqIdx < 0) {
      return el.attributes.has(inner);
    }
    const attr = inner.slice(0, eqIdx);
    const val = inner.slice(eqIdx + 1).replace(/^"|"$/g, '');
    return el.getAttribute(attr) === val;
  }
  return el.tagName === selector.toUpperCase();
}

function createMockEnv(): { doc: Document; container: MockElement } {
  const doc = {
    createElement: (tag: string) => new MockElement(tag),
  } as unknown as Document;
  const container = new MockElement('div');
  return { doc, container };
}

function makePacketRows(count: number): PacketRow[] {
  const rows: PacketRow[] = new Array(count);
  for (let i = 0; i < count; i += 1) {
    rows[i] = {
      index: i,
      timestampSec: i * 0.001,
      srcIp: '192.168.1.10',
      dstIp: '1.1.1.1',
      srcPort: 50000 + (i % 1000),
      dstPort: 443,
      protocol: i % 3 === 0 ? 'TLS' : i % 3 === 1 ? 'QUIC' : 'DNS',
      length: 64 + (i % 512),
      info: `Packet #${i + 1}`,
      asnLabel: i % 2 === 0 ? 'AS13335 Cloudflare' : 'Private / RFC1918',
      tlsPosture: i % 3 === 0 ? 'pqc' : i % 3 === 1 ? 'hybrid' : undefined,
    };
  }
  return rows;
}

const SAMPLE_DISSECTION: readonly DissectionNode[] = [
  {
    id: 'l2-eth',
    layer: 'L2',
    label: 'Ethernet II',
    value: 'Src: 00:11:22:33:44:55',
    offset: 0,
    length: 14,
    children: [
      {
        id: 'l2-eth-type',
        label: 'EtherType',
        value: 'IPv4 (0x0800)',
        offset: 12,
        length: 2,
      },
    ],
  },
  {
    id: 'l3-ip',
    layer: 'L3',
    label: 'Internet Protocol Version 4',
    value: '192.168.1.10 -> 1.1.1.1',
    offset: 14,
    length: 20,
    children: [
      {
        id: 'l3-ip-src',
        label: 'Source Address',
        value: '192.168.1.10',
        offset: 26,
        length: 4,
      },
      {
        id: 'l3-ip-dst',
        label: 'Destination Address',
        value: '1.1.1.1',
        offset: 30,
        length: 4,
      },
    ],
  },
  {
    id: 'l7-tls',
    layer: 'L7',
    label: 'Transport Layer Security',
    value: 'TLSv1.3 ClientHello',
    offset: 34,
    length: 30,
    children: [
      {
        id: 'l7-tls-sni',
        label: 'Server Name Indication',
        value: 'pq.cloudflareresearch.com',
        offset: 48,
        length: 12,
      },
    ],
  },
];

describe('FilterBar', () => {
  it('validates live syntax, exposes inline error spans, and inserts autocomplete chips', () => {
    const { doc, container } = createMockEnv();
    const onChange = vi.fn();
    const bar = createFilterBar(container as unknown as HTMLElement, {
      doc,
      onChange,
    });

    const root = bar.root as unknown as MockElement;
    const input = root.querySelector('.filter-input')!;
    const status = root.querySelector('.filter-status')!;
    const errorBanner = root.querySelector('.filter-error')!;

    expect(status.dataset.status).toBe('empty');
    expect(errorBanner.hidden).toBe(true);

    // Click field chip `proto`
    const protoChip = root
      .querySelectorAll('.filter-chip')
      .find((el) => el.textContent === 'proto');
    expect(protoChip).toBeDefined();
    protoChip!.click();
    expect(bar.getState().value).toBe('proto ');
    expect(onChange).toHaveBeenCalledTimes(1);

    // Click operator chip `==`
    const eqChip = root
      .querySelectorAll('.filter-chip')
      .find((el) => el.textContent === '==');
    expect(eqChip).toBeDefined();
    eqChip!.click();
    expect(bar.getState().value).toBe('proto == ');

    // Click value chip `tls`
    const tlsChip = root
      .querySelectorAll('.filter-chip')
      .find((el) => el.textContent === 'tls');
    expect(tlsChip).toBeDefined();
    tlsChip!.click();
    expect(bar.getState().value).toBe('proto == tls');
    expect(bar.getState().ok).toBe(true);
    expect(status.dataset.status).toBe('valid');
    expect(errorBanner.hidden).toBe(true);

    // Enter invalid syntax and verify inline error span messaging
    input.value = 'proto === tls';
    input.selectionStart = input.value.length;
    input.dispatchEvent({ type: 'input' });

    expect(bar.getState().ok).toBe(false);
    expect(status.dataset.status).toBe('invalid');
    expect(errorBanner.hidden).toBe(false);
    expect(errorBanner.textContent).toContain('Syntax error [');
    expect(errorBanner.dataset.spanStart).toBeDefined();
    expect(errorBanner.dataset.spanEnd).toBeDefined();

    // Clear button resets filter
    const clearBtn = root.querySelector('.filter-clear-button')!;
    clearBtn.click();
    expect(bar.getState().value).toBe('');
    expect(bar.getState().isEmpty).toBe(true);
    expect(errorBanner.hidden).toBe(true);

    bar.dispose();
  });
});

describe('PacketTable', () => {
  it('virtualises 100,000+ rows to O(visible rows) DOM nodes and renders badges', () => {
    const { doc, container } = createMockEnv();
    const rows = makePacketRows(100_000);
    const onSelect = vi.fn();

    const table = createPacketTable(container as unknown as HTMLElement, {
      doc,
      rows,
      rowHeight: 28,
      viewportHeight: 420,
      overscan: 6,
      onSelect,
    });

    const root = table.root as unknown as MockElement;
    const inner = root.querySelector('.packet-table-inner')!;
    const header = root.querySelector('.packet-table-header')!;
    const viewport = root.querySelector('.packet-table-viewport')!;
    const spacer = root.querySelector('.packet-table-spacer')!;
    const rowsLayer = root.querySelector('.packet-table-rows')!;
    const initialRange = table.getVisibleRange();

    // Header and viewport share the .packet-table-inner horizontal scroll track
    expect(inner.parentNode).toBe(root);
    expect(header.parentNode).toBe(inner);
    expect(viewport.parentNode).toBe(inner);
    expect(viewport.style.overflowY).toBe('auto');
    expect(viewport.style.overflowX).toBe('hidden');

    // 420 / 28 = 15 visible rows + 6 overscan = 21 DOM nodes (never 100,000)
    expect(spacer.style.height).toBe(`${100_000 * 28}px`);
    expect(initialRange.start).toBe(0);
    expect(initialRange.renderedCount).toBe(21);
    expect(rowsLayer.children.length).toBe(21);

    // Protocol, ASN, and TLS PQC posture badges rendered on first row
    const firstRow = rowsLayer.children[0]!;
    expect(firstRow.querySelector('.proto-badge')!.textContent).toBe('TLS');
    expect(firstRow.querySelector('.asn-badge')!.textContent).toBe(
      'AS13335 Cloudflare',
    );
    expect(firstRow.querySelector('.pqc-badge')!.dataset.posture).toBe('pqc');

    // Scroll deep into the 100k dataset
    table.setScrollTop(50_000 * 28);
    const midRange = table.getVisibleRange();
    expect(midRange.start).toBe(50_000 - 6);
    expect(midRange.end).toBe(50_000 + 15 + 6);
    expect(rowsLayer.children.length).toBe(27);
    expect(rowsLayer.style.transform).toBe(
      `translateY(${(50_000 - 6) * 28}px)`,
    );

    // Clicking a rendered row selects it and notifies parent
    rowsLayer.children[0]!.click();
    expect(onSelect).toHaveBeenCalledWith(rows[midRange.start], midRange.start);

    // Pure window computation edge case
    expect(computeVisibleWindow(0, 100, 420, 28, 6)).toEqual({
      start: 0,
      end: 0,
      offsetY: 0,
      totalHeight: 0,
    });

    table.dispose();
  });

  it('emits protocol, zebra, anomaly, and muted cell classes on rows', () => {
    const { doc, container } = createMockEnv();
    const rows: PacketRow[] = [
      {
        index: 0,
        timestampSec: 0.001,
        srcIp: '10.0.0.1',
        dstIp: '1.1.1.1',
        protocol: 'TLS',
        length: 120,
        info: 'ClientHello',
        tlsPosture: 'legacy',
      },
      {
        index: 1,
        timestampSec: 0.002,
        srcIp: '10.0.0.1',
        dstIp: '8.8.8.8',
        protocol: 'DNS',
        length: 72,
        info: 'Standard query response NXDOMAIN',
      },
      {
        index: 2,
        timestampSec: 0.003,
        srcIp: '10.0.0.1',
        dstIp: '10.0.0.2',
        protocol: 'TCP',
        length: 54,
        info: '[RST, ACK] Seq=1 Ack=1',
      },
      {
        index: 3,
        timestampSec: 0.004,
        srcIp: '10.0.0.1',
        dstIp: '10.0.0.2',
        protocol: 'HTTP',
        length: 256,
        info: 'GET /index.html HTTP/1.1',
        asnLabel: 'AS15169 Google',
      },
    ];

    const table = createPacketTable(container as unknown as HTMLElement, {
      doc,
      rows,
      rowHeight: 28,
      viewportHeight: 280,
    });

    const root = table.root as unknown as MockElement;
    const renderedRows = root.querySelectorAll('.packet-row');
    expect(renderedRows).toHaveLength(4);

    expect(renderedRows[0]!.classList.contains('packet-row--even')).toBe(true);
    expect(renderedRows[0]!.classList.contains('packet-row--proto-tls')).toBe(true);
    expect(renderedRows[0]!.classList.contains('packet-row--anomaly')).toBe(true);
    expect(renderedRows[0]!.querySelector('.packet-cell--asn')!.classList.contains('packet-cell--muted')).toBe(true);

    expect(renderedRows[1]!.classList.contains('packet-row--odd')).toBe(true);
    expect(renderedRows[1]!.classList.contains('packet-row--proto-dns')).toBe(true);
    expect(renderedRows[1]!.classList.contains('packet-row--anomaly')).toBe(true);
    expect(renderedRows[1]!.querySelector('.packet-cell--posture')!.classList.contains('packet-cell--muted')).toBe(true);

    expect(renderedRows[2]!.classList.contains('packet-row--proto-tcp')).toBe(true);
    expect(renderedRows[2]!.classList.contains('packet-row--anomaly')).toBe(true);

    expect(renderedRows[3]!.classList.contains('packet-row--proto-http')).toBe(true);
    expect(renderedRows[3]!.classList.contains('packet-row--anomaly')).toBe(false);

    table.dispose();
  });

  it('formats Time column as relative delta from Frame 1 with full epoch title tooltips', () => {
    const { doc, container } = createMockEnv();
    const rows: PacketRow[] = [
      {
        index: 0,
        timestampSec: 1700000000.125,
        srcIp: '10.0.0.1',
        dstIp: '1.1.1.1',
        protocol: 'DNS',
        length: 64,
        info: 'Query',
      },
      {
        index: 1,
        timestampSec: 1700000000.1265,
        srcIp: '1.1.1.1',
        dstIp: '10.0.0.1',
        protocol: 'DNS',
        length: 96,
        info: 'Response',
      },
      {
        index: 2,
        timestampSec: 1700000000.124,
        srcIp: '10.0.0.2',
        dstIp: '10.0.0.1',
        protocol: 'TCP',
        length: 54,
        info: 'Out-of-order frame',
      },
    ];

    const table = createPacketTable(container as unknown as HTMLElement, {
      doc,
      rows,
      rowHeight: 28,
      viewportHeight: 280,
    });

    const root = table.root as unknown as MockElement;
    const timeCells = root.querySelectorAll('.packet-cell--time');
    expect(timeCells).toHaveLength(3);

    expect(timeCells[0]!.textContent).toBe('+0.000000s');
    expect(timeCells[0]!.title).toBe('1700000000.125000');

    expect(timeCells[1]!.textContent).toBe('+0.001500s');
    expect(timeCells[1]!.title).toBe('1700000000.126500');

    expect(timeCells[2]!.textContent).toBe('-0.001000s');
    expect(timeCells[2]!.title).toBe('1700000000.124000');

    table.dispose();
  });
});

describe('DissectionTree & HexViewer synchronization', () => {
  it('highlights and scrolls to exact byte ranges on tree selection and resolves byte clicks', () => {
    const { doc, container: treeHost } = createMockEnv();
    const hexHost = new MockElement('div');
    const packetBytes = new Uint8Array(64);
    for (let i = 0; i < packetBytes.length; i += 1) {
      packetBytes[i] = 0x41 + (i % 26);
    }

    const onByteClick = vi.fn();
    const hex = createHexViewer(hexHost as unknown as HTMLElement, {
      doc,
      bytes: packetBytes,
      bytesPerRow: 16,
      rowHeight: 22,
      viewportHeight: 44, // 2 rows visible at a time to verify scrolling
      dissectionNodes: SAMPLE_DISSECTION,
      onByteClick,
    });

    const tree = createDissectionTree(treeHost as unknown as HTMLElement, {
      doc,
      nodes: SAMPLE_DISSECTION,
      onSelect: (_node, range) => {
        hex.setHighlightRange(range);
      },
    });

    const treeRoot = tree.root as unknown as MockElement;
    const hexRoot = hex.root as unknown as MockElement;

    // Select L7 SNI child [48..60) -> row 3 (offset 48) -> scrollTop should jump to 3 * 22 = 66
    const sniNodeEl = treeRoot
      .querySelectorAll('.dissection-node')
      .find((el) => el.dataset.nodeId === 'l7-tls-sni')!;
    expect(sniNodeEl.dataset.offset).toBe('48');
    expect(sniNodeEl.dataset.length).toBe('12');

    sniNodeEl.click();

    expect(hex.getClampedHighlight()).toEqual({ start: 48, end: 60 });
    expect(hex.getScrollTop()).toBe(66);

    const highlightedHex = hexRoot
      .querySelectorAll('.hex-byte')
      .filter((el) => el.classList.contains('is-highlighted'));
    const highlightedAscii = hexRoot
      .querySelectorAll('.ascii-char')
      .filter((el) => el.classList.contains('is-highlighted'));

    expect(highlightedHex.length).toBe(12);
    expect(highlightedAscii.length).toBe(12);
    expect(highlightedHex[0]!.dataset.offset).toBe('48');
    expect(highlightedHex[11]!.dataset.offset).toBe('59');

    // Clicking a hex byte resolves deepest matching dissection node
    const byteAt50 = hexRoot
      .querySelectorAll('.hex-byte')
      .find((el) => el.dataset.offset === '50')!;
    byteAt50.click();
    expect(onByteClick).toHaveBeenCalledWith(
      50,
      expect.objectContaining({ id: 'l7-tls-sni' }),
    );
    expect(findDeepestNodeAtOffset(SAMPLE_DISSECTION, 27)?.id).toBe(
      'l3-ip-src',
    );

    // Collapsing a parent node hides its children
    const l7Toggle = treeRoot
      .querySelectorAll('.dissection-node')
      .find((el) => el.dataset.nodeId === 'l7-tls')!
      .querySelector('.tree-toggle')!;
    l7Toggle.click();
    expect(tree.isExpanded('l7-tls')).toBe(false);
    expect(
      treeRoot
        .querySelectorAll('.dissection-node')
        .find((el) => el.dataset.nodeId === 'l7-tls-sni'),
    ).toBeUndefined();

    // Out-of-bounds highlight ranges clamp safely to buffer bounds
    hex.setHighlightRange({ offset: 56, length: 40 });
    expect(hex.getClampedHighlight()).toEqual({ start: 56, end: 64 });
    expect(clampByteRange({ offset: -4, length: 10 }, 64)).toEqual({
      start: 0,
      end: 6,
    });
    expect(clampByteRange({ offset: 100, length: 5 }, 64)).toBeNull();
    expect(clampByteRange({ offset: 10, length: 0 }, 64)).toBeNull();

    tree.dispose();
    hex.dispose();
  });

  it('virtualizes large buffers, delegates byte clicks, and toggles highlights incrementally without DOM rebuilds', () => {
    const { doc, container: hexHost } = createMockEnv();
    const totalBytes = 65_536; // 4,096 rows at 16 bytes/row
    const largeBytes = new Uint8Array(totalBytes);
    for (let i = 0; i < totalBytes; i += 1) {
      largeBytes[i] = i & 0xff;
    }

    const onByteClick = vi.fn();
    const hex = createHexViewer(hexHost as unknown as HTMLElement, {
      doc,
      bytes: largeBytes,
      bytesPerRow: 16,
      rowHeight: 22,
      viewportHeight: 110, // 5 visible rows
      overscan: 2,
      onByteClick,
    });

    const hexRoot = hex.root as unknown as MockElement;
    const spacer = hexRoot.querySelector('.hex-viewer-spacer')!;
    const rowsContainer = hexRoot.querySelector('.hex-viewer-rows')!;

    // Only visible + overscan rows are rendered (5 + 2 = 7), never 4,096
    expect(spacer.style.height).toBe(`${4096 * 22}px`);
    expect(rowsContainer.children.length).toBe(7);

    // Event delegation: single click listener on rowsContainer, zero on individual cells
    expect(rowsContainer.listeners.get('click')?.size).toBe(1);
    const firstRow = rowsContainer.children[0]!;
    const firstHexByte = firstRow.querySelector('.hex-byte')!;
    const firstAsciiChar = firstRow.querySelector('.ascii-char')!;
    expect(firstHexByte.listeners.size).toBe(0);
    expect(firstAsciiChar.listeners.size).toBe(0);

    // Clicking either hex or ascii cell delegates to rowsContainer
    firstAsciiChar.click();
    expect(onByteClick).toHaveBeenCalledWith(0, null);

    // Selecting a highlight within the already-rendered window toggles classes in-place
    hex.setHighlightRange({ offset: 2, length: 4 });
    expect(rowsContainer.children[0]).toBe(firstRow);
    expect(firstRow.querySelector('.hex-byte')).toBe(firstHexByte);

    let highlightedHex = hexRoot
      .querySelectorAll('.hex-byte')
      .filter((el) => el.classList.contains('is-highlighted'));
    expect(highlightedHex.map((el) => el.dataset.offset)).toEqual([
      '2',
      '3',
      '4',
      '5',
    ]);

    // Updating highlight within the same window clears old and applies new without rebuilding DOM
    hex.setHighlightRange({ offset: 4, length: 3 });
    expect(rowsContainer.children[0]).toBe(firstRow);
    highlightedHex = hexRoot
      .querySelectorAll('.hex-byte')
      .filter((el) => el.classList.contains('is-highlighted'));
    expect(highlightedHex.map((el) => el.dataset.offset)).toEqual([
      '4',
      '5',
      '6',
    ]);
    expect(firstHexByte.classList.contains('is-highlighted')).toBe(false);

    // Jumping to a far-away offset scrolls and shifts the virtualized window
    hex.setHighlightRange({ offset: 32_000, length: 8 });
    expect(hex.getScrollTop()).toBe(2000 * 22);
    expect(rowsContainer.children.length).toBe(9); // 2 overscan + 5 visible + 2 overscan
    expect(rowsContainer.style.transform).toBe(
      `translateY(${(2000 - 2) * 22}px)`,
    );

    const jumpedByte = hexRoot
      .querySelectorAll('.hex-byte')
      .find((el) => el.dataset.offset === '32003')!;
    expect(jumpedByte.classList.contains('is-highlighted')).toBe(true);
    jumpedByte.click();
    expect(onByteClick).toHaveBeenCalledWith(32_003, null);

    hex.dispose();
  });

  it('renders DissectionTree Expand/Collapse All header and normalised data-layer attributes', () => {
    const { doc, container } = createMockEnv();
    const nestedNodes: readonly DissectionNode[] = [
      {
        id: 'frame-0',
        layer: 'frame',
        label: 'Frame 1',
        offset: 0,
        length: 64,
        children: [
          {
            id: 'net-ip',
            layer: 'network',
            label: 'IPv4',
            offset: 14,
            length: 20,
            children: [
              {
                id: 'tls-rec',
                layer: 'TLS',
                label: 'TLS Record',
                offset: 34,
                length: 30,
              },
            ],
          },
        ],
      },
      {
        id: 'l2-node',
        layer: 'L2',
        label: 'Ethernet II',
        offset: 0,
        length: 14,
      },
    ];

    const tree = createDissectionTree(container as unknown as HTMLElement, {
      doc,
      nodes: nestedNodes,
    });

    const root = tree.root as unknown as MockElement;
    expect(root.querySelector('.dissection-tree-title')!.textContent).toBe('Packet Details');

    const expandAllBtn = root.querySelector('.dissection-tree-btn--expand')!;
    const collapseAllBtn = root.querySelector('.dissection-tree-btn--collapse')!;

    // Initially top-level is expanded, grandchild is collapsed
    expect(tree.isExpanded('frame-0')).toBe(true);
    expect(tree.isExpanded('net-ip')).toBe(false);

    // Expand All reveals nested grandchild and exposes normalised data-layer
    expandAllBtn.click();
    expect(tree.isExpanded('net-ip')).toBe(true);
    const badges = root.querySelectorAll('.dissection-layer-badge');
    expect(badges.map((b) => b.dataset.layer)).toEqual([
      'frame',
      'network',
      'tls',
      'l2',
    ]);

    // Collapse All collapses all expandable nodes
    collapseAllBtn.click();
    expect(tree.isExpanded('frame-0')).toBe(false);
    expect(tree.isExpanded('net-ip')).toBe(false);
    expect(
      root
        .querySelectorAll('.dissection-node')
        .find((el) => el.dataset.nodeId === 'net-ip'),
    ).toBeUndefined();

    tree.dispose();
  });

  it('renders HexViewer ruler header and byte-class modifiers for zero, printable, and control bytes', () => {
    const { doc, container } = createMockEnv();
    const bytes = new Uint8Array(16);
    bytes[0] = 0x00; // zero
    bytes[1] = 0x41; // printable 'A'
    bytes[2] = 0x0a; // control '\n'
    bytes[3] = 0xff; // control/non-ascii

    const hex = createHexViewer(container as unknown as HTMLElement, {
      doc,
      bytes,
      bytesPerRow: 16,
      rowHeight: 22,
      viewportHeight: 88,
    });

    const root = hex.root as unknown as MockElement;
    const ruler = root.querySelector('.hex-ruler')!;
    expect(ruler.querySelector('.hex-ruler-offset')!.textContent).toBe('OFFSET');
    expect(ruler.querySelector('.hex-ruler-ascii')!.textContent).toBe('ASCII');

    const rulerBytes = ruler.querySelectorAll('.hex-ruler-byte');
    expect(rulerBytes).toHaveLength(16);
    expect(rulerBytes[0]!.textContent).toBe('00');
    expect(rulerBytes[8]!.classList.contains('hex-byte--mid-gap')).toBe(true);
    expect(rulerBytes[15]!.textContent).toBe('0F');

    const firstRow = root.querySelector('.hex-row')!;
    expect(firstRow.classList.contains('hex-row--even')).toBe(true);

    const rowHexBytes = firstRow.querySelectorAll('.hex-byte');
    expect(rowHexBytes[0]!.classList.contains('hex-byte--zero')).toBe(true);
    expect(rowHexBytes[1]!.classList.contains('hex-byte--printable')).toBe(true);
    expect(rowHexBytes[2]!.classList.contains('hex-byte--control')).toBe(true);
    expect(rowHexBytes[3]!.classList.contains('hex-byte--control')).toBe(true);

    const rowAscii = firstRow.querySelectorAll('.ascii-char');
    expect(rowAscii[0]!.classList.contains('ascii-char--dot')).toBe(true);
    expect(rowAscii[1]!.classList.contains('ascii-char--dot')).toBe(false);
    expect(rowAscii[2]!.classList.contains('ascii-char--dot')).toBe(true);

    hex.dispose();
  });
});
