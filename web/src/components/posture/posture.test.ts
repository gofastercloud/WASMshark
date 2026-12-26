import { describe, expect, it, vi } from 'vitest';
import { AsnResolver } from '../../asn/index.ts';
import { parseFilter } from '../../filter/index.ts';
import {
  buildJa4FilterExpr,
  CLASSICAL_EXPOSED_FILTER,
  computePostureSummary,
  createAsnImportControl,
  createPqcPostureBar,
  PQC_PROTECTED_FILTER,
  type PostureSessionRecord,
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
  title = '';
  value = '';
  files: File[] | null = null;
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

describe('PqcPostureBar', () => {
  it('aggregates unique sessions and ranks top JA4 fingerprints deterministically', () => {
    const sessions: PostureSessionRecord[] = [
      { sessionId: 's1', tlsPosture: 'pqc', ja4: 't13d_pqc_a' },
      { sessionId: 's1', tlsPosture: 'pqc', ja4: 't13d_pqc_a' },
      { sessionId: 's2', tlsPosture: 'hybrid', ja4: 't13d_hyb_b' },
      { sessionId: 's3', tlsPosture: 'classical', ja4: 't13d_cls_c' },
      { sessionId: 's4', tlsPosture: 'legacy', ja4: 't13d_cls_c' },
    ];

    const summary = computePostureSummary(sessions, 2);
    expect(summary.totalSessions).toBe(4);
    expect(summary.pqcProtectedCount).toBe(2);
    expect(summary.classicalExposedCount).toBe(2);
    expect(summary.pqcProtectedPct).toBe(50);
    expect(summary.classicalExposedPct).toBe(50);
    expect(summary.topJa4).toEqual([
      { ja4: 't13d_cls_c', count: 2 },
      { ja4: 't13d_hyb_b', count: 1 },
    ]);
  });

  it('emits valid display-filter expressions when posture badges or JA4 chips are clicked', () => {
    const doc = createMockDoc();
    const container = new MockElement('div');
    const emitted: string[] = [];

    const bar = createPqcPostureBar(container as unknown as HTMLElement, {
      doc,
      sessions: [
        { sessionId: 's1', tlsPosture: 'pqc', ja4: 't13d1516h2_8daaf615' },
        { sessionId: 's2', tlsPosture: 'classical', ja4: 't13d1516h2_deadbeef' },
      ],
      onFilterSelect: (expr) => emitted.push(expr),
    });

    const root = bar.root as unknown as MockElement;
    const pqcBtn = root.findAll((el) => el.classList.contains('posture-badge--pqc'))[0]!;
    const exposedBtn = root.findAll((el) =>
      el.classList.contains('posture-badge--exposed'),
    )[0]!;
    const ja4Chips = root.findAll((el) =>
      el.classList.contains('posture-ja4-chip'),
    );

    expect(exposedBtn.classList.contains('posture-badge--alert')).toBe(true);
    expect(ja4Chips).toHaveLength(2);

    pqcBtn.click();
    exposedBtn.click();
    ja4Chips[0]!.click();

    expect(emitted).toEqual([
      PQC_PROTECTED_FILTER,
      CLASSICAL_EXPOSED_FILTER,
      buildJa4FilterExpr('t13d1516h2_8daaf615'),
    ]);

    for (const expr of emitted) {
      const parsed = parseFilter(expr);
      expect(parsed.diagnostics).toEqual([]);
      expect(parsed.ast).not.toBeNull();
    }

    bar.setSessions([{ sessionId: 's1', tlsPosture: 'pqc' }]);
    expect(exposedBtn.classList.contains('posture-badge--alert')).toBe(false);

    bar.dispose();
  });
});

describe('AsnImportControl', () => {
  it('imports local CSV/TSV ASN tables strictly in memory and resets to default', async () => {
    const doc = createMockDoc();
    const container = new MockElement('div');
    const resolver = new AsnResolver();
    const baselineSize = resolver.size;
    const onChange = vi.fn();
    const fetchSpy = vi.spyOn(globalThis, 'fetch');

    const control = createAsnImportControl(container as unknown as HTMLElement, {
      resolver,
      doc,
      onChange,
    });

    expect(control.getState().isCustom).toBe(false);
    expect(control.getState().activePrefixCount).toBe(baselineSize);

    const csv = [
      'cidr,asn,org,class',
      '203.0.113.0/24,AS64512,Example Lab Net,PUBLIC',
      '198.51.100.0/24,AS64513,Test Peer,PUBLIC',
    ].join('\n');

    const fakeFile = {
      name: 'custom-asn.csv',
      text: async () => csv,
    } as unknown as File;

    await control.importFile(fakeFile);

    expect(control.getState().isCustom).toBe(true);
    expect(control.getState().sourceName).toBe('custom-asn.csv');
    expect(control.getState().importedCount).toBe(2);
    expect(resolver.lookup('203.0.113.42')?.asn).toBe('AS64512');
    expect(onChange).toHaveBeenCalledTimes(1);

    const root = control.root as unknown as MockElement;
    const resetBtn = root.findAll((el) =>
      el.classList.contains('asn-reset-button'),
    )[0]!;
    expect(resetBtn.disabled).toBe(false);

    resetBtn.click();
    expect(control.getState().isCustom).toBe(false);
    expect(control.getState().activePrefixCount).toBe(baselineSize);
    expect(resolver.lookup('203.0.113.42')?.asn).toBeNull();
    expect(fetchSpy).not.toHaveBeenCalled();

    fetchSpy.mockRestore();
    control.dispose();
  });
});
