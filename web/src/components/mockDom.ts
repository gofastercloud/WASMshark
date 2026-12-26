type Listener = (event: unknown) => void;

/** Minimal DOMTokenList mock for component unit tests. */
export class MockClassList {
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

/** Minimal HTMLElement mock for component unit tests. */
export class MockElement {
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

/** Creates a minimal Document mock backed by {@link MockElement}. */
export function createMockDoc(): Document {
  return {
    createElement: (tag: string) => new MockElement(tag),
  } as unknown as Document;
}
