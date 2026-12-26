import { describe, expect, it, vi } from 'vitest';
import { SAMPLE_CAPTURES } from '../samples/index.ts';
import type { WasmWorkerClient } from '../worker/client.ts';
import type { CaptureIndex } from '../worker/types.ts';
import {
  createIntakeView,
  formatByteSize,
  type IntakeViewOptions,
} from './intakeView.ts';
import {
  DEFAULT_MAX_CAPTURE_BYTES,
  SOFT_WARN_CAPTURE_BYTES,
  sniffCaptureMagic,
  validateCapture,
  validateCaptureMeta,
} from './validate.ts';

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
  files: File[] | null = null;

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

function makeMockFile(name: string, bytes: Uint8Array): File {
  return {
    name,
    size: bytes.byteLength,
    arrayBuffer: async () => bytes.slice().buffer,
  } as unknown as File;
}

function deferred<T>(): {
  promise: Promise<T>;
  resolve: (value: T) => void;
  reject: (reason: Error) => void;
} {
  let resolve!: (value: T) => void;
  let reject!: (reason: Error) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

describe('validateCapture & sniffCaptureMagic', () => {
  it('accepts all four PCAP magics and PCAPNG SHB magic', () => {
    const magics: Array<[number[], 'pcap' | 'pcapng', string]> = [
      [[0xa1, 0xb2, 0xc3, 0xd4, 0, 2], 'pcap', 'be-us.pcap'],
      [[0xd4, 0xc3, 0xb2, 0xa1, 2, 0], 'pcap', 'le-us.PCAP'],
      [[0xa1, 0xb2, 0x3c, 0x4d, 0, 2], 'pcap', 'be-ns.pcap'],
      [[0x4d, 0x3c, 0xb2, 0xa1, 2, 0], 'pcap', 'le-ns.pcap'],
      [[0x0a, 0x0d, 0x0d, 0x0a, 28, 0], 'pcapng', 'trace.pcapng'],
    ];

    for (const [bytes, expectedFormat, filename] of magics) {
      const data = new Uint8Array(bytes);
      expect(sniffCaptureMagic(data)).toBe(expectedFormat);
      const res = validateCapture(filename, data);
      expect(res).toMatchObject({ ok: true, format: expectedFormat });
    }
  });

  it('enforces 512 MiB hard cap and attaches non-blocking soft warning above 250 MiB', () => {
    expect(DEFAULT_MAX_CAPTURE_BYTES).toBe(512 * 1024 * 1024);
    expect(SOFT_WARN_CAPTURE_BYTES).toBe(250 * 1024 * 1024);

    const underWarn = validateCaptureMeta('normal.pcap', 250 * 1024 * 1024);
    expect(underWarn).toEqual({
      ok: true,
      extension: '.pcap',
      byteLength: 250 * 1024 * 1024,
    });

    const softWarn = validateCaptureMeta('large.pcapng', 300 * 1024 * 1024);
    expect(softWarn.ok).toBe(true);
    if (softWarn.ok) {
      expect(softWarn.warning).toContain('300.0 MiB');
      expect(softWarn.warning).toContain('250 MiB');
    }

    const atCap = validateCaptureMeta('max.pcap', 512 * 1024 * 1024);
    expect(atCap.ok).toBe(true);

    const overCap = validateCaptureMeta('too-big.pcap', 512 * 1024 * 1024 + 1);
    expect(overCap).toMatchObject({
      ok: false,
      code: 'FILE_TOO_LARGE',
    });
  });

  it('rejects invalid extensions, empty/short buffers, bad magics, and oversized captures', () => {
    const validPcap = new Uint8Array([0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00]);

    expect(validateCapture('notes.txt', validPcap)).toMatchObject({
      ok: false,
      code: 'INVALID_EXTENSION',
    });
    expect(validateCapture('empty.pcap', new Uint8Array(0))).toMatchObject({
      ok: false,
      code: 'EMPTY_FILE',
    });
    expect(validateCapture('short.pcap', new Uint8Array([0xd4, 0xc3]))).toMatchObject({
      ok: false,
      code: 'TOO_SHORT',
    });
    expect(
      validateCapture('bad.pcapng', new Uint8Array([0x01, 0x02, 0x03, 0x04])),
    ).toMatchObject({
      ok: false,
      code: 'INVALID_MAGIC',
    });
    expect(
      validateCapture('big.pcap', validPcap, { maxBytes: 4 }),
    ).toMatchObject({
      ok: false,
      code: 'FILE_TOO_LARGE',
    });
    expect(() =>
      validateCapture('bad-limit.pcap', validPcap, { maxBytes: 0 }),
    ).toThrow(RangeError);
  });
});

describe('createIntakeView', () => {
  it('dispatches drag-and-drop and file-picker selections to the worker client and renders summary', async () => {
    const doc = createMockDocument();
    const host = new MockElement('div') as unknown as HTMLElement;
    const parseCapture = vi.fn<WasmWorkerClient['parseCapture']>(
      async () => ({
        format: 'pcap',
        packetCount: 3,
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
    const fileInput = root.findByClass('file-picker-input')!;

    expect(fileInput.accept).toBe('.pcap,.pcapng');
    expect(dropZone.getAttribute('role')).toBe('region');

    // Drag enter/over activates drop zone, dragleave clears it
    dropZone.dispatchEvent({ type: 'dragenter' });
    expect(dropZone.classList.contains('drop-zone--active')).toBe(true);
    dropZone.dispatchEvent({ type: 'dragleave' });
    expect(dropZone.classList.contains('drop-zone--active')).toBe(false);

    // Drop a valid PCAP file
    const pcapBytes = SAMPLE_CAPTURES[0]!.generate();
    const droppedFile = makeMockFile('capture.pcap', pcapBytes);
    dropZone.dispatchEvent({
      type: 'drop',
      dataTransfer: { files: [droppedFile] },
    });

    await vi.waitFor(() => {
      expect(view.getState().status).toBe('ready');
    });

    expect(parseCapture).toHaveBeenCalledTimes(1);
    expect(parseCapture.mock.calls[0]![0]).toBeInstanceOf(ArrayBuffer);

    const summary = root.findByClass('parse-summary')!;
    expect(summary.hidden).toBe(false);
    expect(summary.textContent).toContain('capture.pcap');
    expect(summary.textContent).toContain('PCAP');
    expect(summary.textContent).toContain(formatByteSize(pcapBytes.byteLength));
    expect(summary.textContent).toContain('3 packets');

    // File picker selection
    const pcapngBytes = SAMPLE_CAPTURES[1]!.generate();
    const pickedFile = makeMockFile('picked.pcapng', pcapngBytes);
    parseCapture.mockResolvedValueOnce({
      format: 'pcapng',
      packetCount: 1,
      truncated: true,
      packets: [],
    });

    fileInput.files = [pickedFile];
    fileInput.value = 'C:\\fakepath\\picked.pcapng';
    fileInput.dispatchEvent({ type: 'change' });

    await vi.waitFor(() => {
      expect(view.getState().status).toBe('ready');
      expect(view.getState().filename).toBe('picked.pcapng');
    });

    expect(fileInput.value).toBe('');
    expect(summary.textContent).toContain('picked.pcapng');
    expect(summary.textContent).toContain('PCAPNG');
    expect(summary.textContent).toContain('1 packet (truncated)');

    view.dispose();
  });

  it('loads built-in samples on one-click button press', async () => {
    const doc = createMockDocument();
    const host = new MockElement('div') as unknown as HTMLElement;
    const parseCapture = vi.fn<WasmWorkerClient['parseCapture']>(
      async () => ({
        format: 'pcapng',
        packetCount: 8,
        truncated: false,
        packets: [],
      }),
    );

    const view = createIntakeView(host, {
      doc,
      client: { parseCapture },
    });

    const root = view.root as unknown as MockElement;
    const buttons = root.findAll((el) =>
      el.classList.contains('sample-button'),
    );
    expect(buttons).toHaveLength(SAMPLE_CAPTURES.length);

    buttons[1]!.click();

    await vi.waitFor(() => {
      expect(view.getState().status).toBe('ready');
    });

    expect(parseCapture).toHaveBeenCalledTimes(1);
    expect(view.getState().filename).toBe(SAMPLE_CAPTURES[1]!.filename);
    expect(root.findByClass('parse-summary')!.textContent).toContain(
      '8 packets',
    );

    view.dispose();
  });

  it('enforces latest-request-wins when a newer capture is triggered while an earlier parse is in flight', async () => {
    const doc = createMockDocument();
    const host = new MockElement('div') as unknown as HTMLElement;

    const first = deferred<CaptureIndex>();
    const second = deferred<CaptureIndex>();
    const parseCapture = vi
      .fn<WasmWorkerClient['parseCapture']>()
      .mockReturnValueOnce(first.promise)
      .mockReturnValueOnce(second.promise);

    const view = createIntakeView(host, {
      doc,
      client: { parseCapture },
    });

    const p1 = view.loadSample(SAMPLE_CAPTURES[0]!);
    const p2 = view.loadSample(SAMPLE_CAPTURES[1]!);

    second.resolve({
      format: 'pcapng',
      packetCount: 8,
      truncated: false,
      packets: [],
    });
    await p2;

    expect(view.getState()).toMatchObject({
      status: 'ready',
      filename: SAMPLE_CAPTURES[1]!.filename,
    });

    // Stale first request resolves/rejects later and must be ignored
    first.reject(new Error('stale failure'));
    await p1;

    expect(view.getState()).toMatchObject({
      status: 'ready',
      filename: SAMPLE_CAPTURES[1]!.filename,
    });
    expect((view.root as unknown as MockElement).findByClass('status-banner--error')!.hidden).toBe(true);

    view.dispose();
  });

  it('renders recoverable error banners safely via textContent', async () => {
    const doc = createMockDocument();
    const host = new MockElement('div') as unknown as HTMLElement;
    const parseCapture = vi.fn<WasmWorkerClient['parseCapture']>();

    const view = createIntakeView(host, {
      doc,
      client: { parseCapture },
    });

    const root = view.root as unknown as MockElement;
    const xssFilename = '<img src=x onerror=alert(1)>.txt';
    await view.loadFile(
      makeMockFile(xssFilename, new Uint8Array([0xd4, 0xc3, 0xb2, 0xa1])),
    );

    const errorBanner = root.findByClass('status-banner--error')!;
    const errorMsg = root.findByClass('error-message')!;
    expect(errorBanner.hidden).toBe(false);
    expect(errorMsg.textContent).toContain(xssFilename);
    expect(parseCapture).not.toHaveBeenCalled();

    // Dismiss resets to idle
    root.findByClass('dismiss-button')!.click();
    expect(view.getState().status).toBe('idle');
    expect(errorBanner.hidden).toBe(true);

    view.dispose();
  });

  it('preserves byteLength in summary UI and onParsed when parseCapture detaches the transferred ArrayBuffer', async () => {
    const doc = createMockDocument();
    const host = new MockElement('div') as unknown as HTMLElement;
    const sample = SAMPLE_CAPTURES[0]!;
    const expectedBytes = sample.generate().byteLength;
    expect(expectedBytes).toBeGreaterThan(0);

    const parseCapture = vi.fn<WasmWorkerClient['parseCapture']>(
      async (buffer) => {
        // Simulate Web Worker transfer ownership by detaching the ArrayBuffer.
        structuredClone(buffer, { transfer: [buffer] });
        expect(buffer.byteLength).toBe(0);
        return {
          format: 'pcap',
          packetCount: 8,
          truncated: false,
          packets: [],
        };
      },
    );
    const onParsed = vi.fn<NonNullable<IntakeViewOptions['onParsed']>>();

    const view = createIntakeView(host, {
      doc,
      client: { parseCapture },
      onParsed,
    });

    await view.loadSample(sample);

    expect(parseCapture).toHaveBeenCalledTimes(1);
    expect(view.getState()).toMatchObject({
      status: 'ready',
      filename: sample.filename,
      byteLength: expectedBytes,
    });

    const summary = (view.root as unknown as MockElement).findByClass(
      'parse-summary',
    )!;
    expect(summary.textContent).toContain(
      `${formatByteSize(expectedBytes)} (${expectedBytes} bytes)`,
    );
    expect(onParsed).toHaveBeenCalledWith(
      expect.objectContaining({ format: 'pcap', packetCount: 8 }),
      { filename: sample.filename, byteLength: expectedBytes },
    );

    view.dispose();
  });

  it('renders non-blocking soft size warning via textContent while proceeding with parsing', async () => {
    const doc = createMockDocument();
    const host = new MockElement('div') as unknown as HTMLElement;
    const parseCapture = vi.fn<WasmWorkerClient['parseCapture']>(
      async () => ({
        format: 'pcap',
        packetCount: 2,
        truncated: false,
        packets: [],
      }),
    );

    const view = createIntakeView(host, {
      doc,
      client: { parseCapture },
      softWarnBytes: 10,
      maxBytes: 1024,
    });

    const root = view.root as unknown as MockElement;
    const warningBanner = root.findByClass('status-banner--warning')!;
    expect(warningBanner.hidden).toBe(true);

    const payload = new Uint8Array(64);
    payload.set([0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00], 0);
    const xssName = '<script>alert(1)</script>.pcap';
    await view.loadFile(makeMockFile(xssName, payload));

    expect(parseCapture).toHaveBeenCalledTimes(1);
    expect(view.getState().status).toBe('ready');
    expect(view.getState().warningMessage).toContain(xssName);
    expect(warningBanner.hidden).toBe(false);
    expect(warningBanner.textContent).toContain(xssName);

    view.dispose();
  });
});
