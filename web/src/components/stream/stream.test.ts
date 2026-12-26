import { describe, expect, it, vi } from 'vitest';
import { createApp, type WorkspaceDataset } from '../../App.ts';
import { parseFilter } from '../../filter/index.ts';
import {
  buildSessionFilterExpr,
  createSessionStreamFollower,
  formatStreamAscii,
  formatStreamHex,
  type SessionStreamData,
} from './index.ts';

type Listener = (event: unknown) => void;

class MockClassList {
  private readonly classes = new Set<string>();

  syncFromString(value: string): void {
    this.classes.clear();
    for (const part of value.split(/\s+/)) {
      if (part) this.classes.add(part);
    }
  }

  add(...tokens: string[]): void {
    for (const token of tokens) this.classes.add(token);
  }

  remove(...tokens: string[]): void {
    for (const token of tokens) this.classes.delete(token);
  }

  toggle(token: string, force?: boolean): boolean {
    if (force === true) {
      this.classes.add(token);
      return true;
    }
    if (force === false) {
      this.classes.delete(token);
      return false;
    }
    if (this.classes.has(token)) {
      this.classes.delete(token);
      return false;
    }
    this.classes.add(token);
    return true;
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
  accept = '';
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
    if (this.children.length === 0) return this._textContent;
    return this._textContent + this.children.map((c) => c.textContent).join('');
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
    for (const child of this.children) child.parentNode = null;
    this.children.length = 0;
    this.append(...nodes);
  }

  remove(): void {
    if (!this.parentNode) return;
    const idx = this.parentNode.children.indexOf(this);
    if (idx >= 0) this.parentNode.children.splice(idx, 1);
    this.parentNode = null;
  }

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

  dispatchEvent(event: { type: string; [key: string]: unknown }): void {
    const evt = { preventDefault: () => {}, ...event };
    for (const listener of this.listeners.get(event.type) ?? []) {
      listener(evt);
    }
  }

  click(): void {
    if (!this.disabled) {
      this.dispatchEvent({ type: 'click', target: this });
    }
  }

  findAll(predicate: (el: MockElement) => boolean): MockElement[] {
    const out: MockElement[] = [];
    const walk = (node: MockElement): void => {
      if (predicate(node)) out.push(node);
      for (const child of node.children) walk(child);
    };
    walk(this);
    return out;
  }
}

function createMockDoc(): Document {
  return {
    createElement: (tag: string) => new MockElement(tag),
  } as unknown as Document;
}

describe('SessionStreamFollower', () => {
  const sampleStream: SessionStreamData = {
    sessionId: 'sess-42',
    clientEndpoint: '192.0.2.10:51234',
    serverEndpoint: '203.0.113.50:443',
    protocol: 'TLSv1.3',
    tls: {
      version: 'TLS 1.3',
      posture: 'hybrid',
      pqcKeyExchange: 'X25519MLKEM768',
      cipherSuite: 'TLS_AES_256_GCM_SHA384',
      sni: 'pqc.example.com',
      alpn: 'h2',
      ja4: 't13d1516h2_8daaf615',
    },
    turns: [
      {
        direction: 'c2s',
        timestampSec: 1.001,
        payload: new TextEncoder().encode('GET / HTTP/1.1\r\n'),
      },
      {
        direction: 's2c',
        timestampSec: 1.025,
        payload: new Uint8Array([0x48, 0x54, 0x54, 0x50, 0x00, 0xff]),
      },
    ],
  };

  it('formats ASCII and hex payloads accurately', () => {
    const bytes = new Uint8Array([0x41, 0x42, 0x00, 0x7f, 0x0a]);
    expect(formatStreamAscii(bytes)).toBe('AB..\n');
    expect(formatStreamHex(bytes)).toBe(
      '00000000  41 42 00 7f 0a                                   |AB...|',
    );
  });

  it('toggles ASCII/Hex views, renders TLS/PQC metadata, and emits valid session filter', () => {
    const doc = createMockDoc();
    const container = new MockElement('div');
    const onFollow = vi.fn();

    const follower = createSessionStreamFollower(
      container as unknown as HTMLElement,
      {
        doc,
        session: sampleStream,
        onFollowSession: onFollow,
      },
    );

    const root = follower.root as unknown as MockElement;
    expect(root.textContent).toContain('X25519MLKEM768');
    expect(root.textContent).toContain('pqc.example.com');
    expect(root.textContent).toContain('GET / HTTP/1.1');

    const hexBtn = root
      .findAll((el) => el.classList.contains('stream-mode-btn'))
      .find((el) => el.textContent === 'Hex')!;
    hexBtn.click();

    expect(follower.getViewMode()).toBe('hex');
    expect(root.textContent).toContain('00000000  47 45 54 20');

    const followBtn = root.findAll((el) =>
      el.classList.contains('stream-follow-btn'),
    )[0]!;
    followBtn.click();

    const expectedExpr = buildSessionFilterExpr('sess-42');
    expect(onFollow).toHaveBeenCalledWith(expectedExpr, 'sess-42');
    expect(parseFilter(expectedExpr).diagnostics).toEqual([]);

    follower.setSession(null);
    expect(followBtn.disabled).toBe(true);
    expect(root.textContent).toContain('Select a packet or session');

    follower.dispose();
  });
});

describe('App workspace integration', () => {
  const dataset: WorkspaceDataset = {
    packets: [
      {
        row: {
          index: 0,
          frameNumber: 1,
          timestampSec: 0.1,
          srcIp: '192.0.2.10',
          dstIp: '203.0.113.50',
          srcPort: 51234,
          dstPort: 443,
          protocol: 'TLS',
          length: 128,
          info: 'Client Hello (X25519MLKEM768)',
          tlsPosture: 'hybrid',
        },
        filterRecord: {
          session: 'sess-1',
          ipSrc: '192.0.2.10',
          ipDst: '203.0.113.50',
          proto: 'tls',
          tlsPosture: 'hybrid',
          tlsJa4: 't13d_hyb_1',
        },
        sessionId: 'sess-1',
        dissection: [
          {
            id: 'tls-1',
            label: 'TLS 1.3 Handshake',
            offset: 0,
            length: 4,
          },
        ],
        bytes: new Uint8Array([0x16, 0x03, 0x01, 0x00]),
      },
      {
        row: {
          index: 1,
          frameNumber: 2,
          timestampSec: 0.2,
          srcIp: '192.0.2.11',
          dstIp: '198.51.100.20',
          srcPort: 51235,
          dstPort: 443,
          protocol: 'TLS',
          length: 96,
          info: 'Client Hello (RSA/ECDHE)',
          tlsPosture: 'classical',
        },
        filterRecord: {
          session: 'sess-2',
          ipSrc: '192.0.2.11',
          ipDst: '198.51.100.20',
          proto: 'tls',
          tlsPosture: 'classical',
          tlsJa4: 't13d_cls_2',
        },
        sessionId: 'sess-2',
        dissection: [
          {
            id: 'tls-2',
            label: 'TLS 1.2 Handshake',
            offset: 0,
            length: 4,
          },
        ],
        bytes: new Uint8Array([0x16, 0x03, 0x03, 0x00]),
      },
    ],
    streams: [
      {
        sessionId: 'sess-1',
        clientEndpoint: '192.0.2.10:51234',
        serverEndpoint: '203.0.113.50:443',
        protocol: 'TLSv1.3',
        tls: { version: 'TLS 1.3', posture: 'hybrid', ja4: 't13d_hyb_1' },
        turns: [{ direction: 'c2s', payload: new Uint8Array([0x48, 0x49]) }],
      },
    ],
  };

  it('re-evaluates active ASN filters and table annotations without re-parsing when ASN table changes', () => {
    const doc = createMockDoc();
    const container = new MockElement('div');
    const app = createApp(container as unknown as HTMLElement, {
      doc,
      initialDataset: dataset,
    });

    app.applyFilter('asn == AS64512');
    expect(app.getFilteredPackets()).toHaveLength(0);

    app.asnControl.importText(
      'cidr,asn,org,class\n203.0.113.0/24,AS64512,PQC Edge Corp,PUBLIC\n',
      'edge.csv',
    );

    expect(app.getFilteredPackets()).toHaveLength(1);
    expect(app.getFilteredPackets()[0]!.sessionId).toBe('sess-1');
    const root = app.root as unknown as MockElement;
    expect(root.textContent).toContain('AS64512 PQC Edge Corp');

    app.selectPacket(0);
    expect(app.streamFollower.getSession()?.sessionId).toBe('sess-1');

    app.asnControl.reset();
    expect(app.getFilteredPackets()).toHaveLength(0);

    app.dispose();
  });

  it('updates filter and posture bar when clicking Follow Session or posture badges', () => {
    const doc = createMockDoc();
    const container = new MockElement('div');
    const app = createApp(container as unknown as HTMLElement, {
      doc,
      initialDataset: dataset,
    });

    expect(app.postureBar.getSummary().totalSessions).toBe(2);
    app.selectPacket(0);

    const streamRoot = app.streamFollower.root as unknown as MockElement;
    const followBtn = streamRoot.findAll((el) =>
      el.classList.contains('stream-follow-btn'),
    )[0]!;
    followBtn.click();

    expect(app.getFilteredPackets()).toHaveLength(1);
    expect(app.postureBar.getSummary().totalSessions).toBe(1);
    expect(app.postureBar.getSummary().pqcProtectedPct).toBe(100);

    app.dispose();
  });
});
