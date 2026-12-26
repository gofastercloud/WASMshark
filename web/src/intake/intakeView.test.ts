import { describe, expect, it, vi } from 'vitest';
import { SAMPLE_CAPTURES, type SampleCapture } from '../samples/index.ts';
import type { WasmWorkerClient } from '../worker/client.ts';
import { createIntakeView } from './intakeView.ts';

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

  private _className = '';
  private _textContent = '';

  hidden = false;
  tabIndex = -1;
  type = '';
  accept = '';
  value = '';
  clickCount = 0;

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
    this.children.push(...nodes);
  }

  replaceChildren(...nodes: MockElement[]): void {
    this.children.length = 0;
    this.children.push(...nodes);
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

  dispatchEvent(event: Record<string, unknown>): void {
    const type = String(event.type);
    const fullEvent = {
      target: this,
      preventDefault: vi.fn(),
      ...event,
    };
    for (const listener of this.listeners.get(type) ?? []) {
      listener(fullEvent);
    }
  }

  click(): void {
    this.clickCount += 1;
    this.dispatchEvent({ type: 'click' });
  }

  findAll(predicate: (el: MockElement) => boolean): MockElement[] {
    const results: MockElement[] = [];
    const visit = (node: MockElement): void => {
      if (predicate(node)) {
        results.push(node);
      }
      for (const child of node.children) {
        visit(child);
      }
    };
    visit(this);
    return results;
  }

  findByClass(cls: string): MockElement | undefined {
    return this.findAll((el) => el.classList.contains(cls))[0];
  }
}

function createMockDocument(): Document {
  return {
    createElement: (tag: string) => new MockElement(tag),
  } as unknown as Document;
}

describe('intakeView hero stage and sample preview pills', () => {
  it('renders decorative radar-ring element and preserves drop-zone ARIA, keyboard, and drag-over semantics', () => {
    const doc = createMockDocument();
    const host = new MockElement('div') as unknown as HTMLElement;
    const parseCapture = vi.fn<WasmWorkerClient['parseCapture']>(
      async () => ({
        format: 'pcap',
        packetCount: 0,
        truncated: false,
        packets: [],
      }),
    );

    const view = createIntakeView(host, {
      doc,
      client: { parseCapture },
    });

    const root = view.root as unknown as MockElement;
    const dropZone = root.findByClass('drop-zone')!;
    const radarRing = dropZone.findByClass('drop-zone-radar');
    const fileInput = root.findByClass('file-picker-input')!;

    expect(dropZone.getAttribute('role')).toBe('region');
    expect(dropZone.getAttribute('aria-label')).toBe('Packet capture drop zone');
    expect(dropZone.tabIndex).toBe(0);
    expect(radarRing).toBeDefined();
    expect(radarRing!.getAttribute('aria-hidden')).toBe('true');

    // Keyboard activation on Enter and Space triggers hidden file input
    dropZone.dispatchEvent({ type: 'keydown', key: 'Enter' });
    dropZone.dispatchEvent({ type: 'keydown', key: ' ' });
    expect(fileInput.clickCount).toBe(2);

    // Drag-over toggles active feedback class and drop clears it
    dropZone.dispatchEvent({ type: 'dragover' });
    expect(dropZone.classList.contains('drop-zone--active')).toBe(true);
    dropZone.dispatchEvent({ type: 'dragleave' });
    expect(dropZone.classList.contains('drop-zone--active')).toBe(false);
    dropZone.dispatchEvent({ type: 'dragenter' });
    expect(dropZone.classList.contains('drop-zone--active')).toBe(true);
    dropZone.dispatchEvent({ type: 'drop', dataTransfer: { files: [] } });
    expect(dropZone.classList.contains('drop-zone--active')).toBe(false);

    view.dispose();
  });

  it('renders protocol and packet-count preview pills from SampleCapture metadata and preserves click handlers', async () => {
    const doc = createMockDocument();
    const host = new MockElement('div') as unknown as HTMLElement;
    const parseCapture = vi.fn<WasmWorkerClient['parseCapture']>(
      async () => ({
        format: 'pcapng',
        packetCount: 36,
        truncated: false,
        packets: [],
      }),
    );

    const customSamples: readonly SampleCapture[] = [
      ...SAMPLE_CAPTURES,
      {
        id: 'single-packet-test',
        name: 'Single Packet',
        filename: 'single.pcap',
        format: 'pcap',
        description: 'One packet test fixture.',
        packetCount: 1,
        highlights: ['mTLS'],
        generate: () => SAMPLE_CAPTURES[0]!.generate(),
      },
    ];

    const view = createIntakeView(host, {
      doc,
      samples: customSamples,
      client: { parseCapture },
    });

    const root = view.root as unknown as MockElement;
    const buttons = root.findAll((el) =>
      el.classList.contains('sample-button'),
    );
    expect(buttons).toHaveLength(customSamples.length);

    // Built-in showcase card includes format, packetCount, and extracted protocol highlight pills
    const showcaseBtn = buttons.find(
      (btn) => btn.getAttribute('data-sample-id') === 'multi-asn-pqc-showcase',
    )!;
    const showcasePills = showcaseBtn
      .findAll((el) => el.classList.contains('sample-pill'))
      .map((el) => el.textContent);
    expect(showcasePills).toContain('PCAPNG');
    expect(showcasePills).toContain('36 packets');
    expect(showcasePills).toContain('PQC');
    expect(showcasePills).toContain('QUIC');

    // Singular packet count and custom short highlight pill
    const singleBtn = buttons.find(
      (btn) => btn.getAttribute('data-sample-id') === 'single-packet-test',
    )!;
    const singlePills = singleBtn
      .findAll((el) => el.classList.contains('sample-pill'))
      .map((el) => el.textContent);
    expect(singlePills).toEqual(['PCAP', '1 packet', 'mTLS']);

    // Clicking sample button still loads the sample
    showcaseBtn.click();
    await vi.waitFor(() => {
      expect(view.getState().status).toBe('ready');
    });
    expect(view.getState().filename).toBe('multi-asn-pqc-showcase.pcapng');

    view.dispose();
  });
});
