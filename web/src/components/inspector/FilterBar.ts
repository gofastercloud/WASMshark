import {
  getFilterSuggestions,
  parseFilter,
  type FilterDiagnostic,
  type FilterSuggestion,
} from '../../filter/index.ts';

/** Current validation and suggestion state of the display-filter bar. */
//bsq:future-use gofastercloud/wasmshark#4
export interface FilterBarState {
  readonly value: string;
  readonly ok: boolean;
  readonly isEmpty: boolean;
  readonly diagnostics: readonly FilterDiagnostic[];
  readonly suggestions: readonly FilterSuggestion[];
}

/** Configuration options for {@link createFilterBar}. */
//bsq:future-use gofastercloud/wasmshark#4
export interface FilterBarOptions {
  readonly value?: string;
  readonly placeholder?: string;
  readonly maxChips?: number;
  readonly doc?: Document;
  readonly onChange?: (state: FilterBarState) => void;
  readonly onSubmit?: (state: FilterBarState) => void;
}

/** Imperative handle returned by {@link createFilterBar}. */
//bsq:future-use gofastercloud/wasmshark#4
export interface FilterBarHandle {
  readonly root: HTMLElement;
  getState(): FilterBarState;
  setValue(value: string, cursor?: number): void;
  applySuggestion(suggestion: FilterSuggestion): void;
  update(
    props: Partial<Pick<FilterBarOptions, 'value' | 'placeholder' | 'maxChips'>>,
  ): void;
  dispose(): void;
}

const DEFAULT_PLACEHOLDER =
  'Display filter (e.g. proto == tls && tls.posture == pqc)';
const DEFAULT_MAX_CHIPS = 12;

function evaluateFilterState(
  value: string,
  cursor: number,
  maxChips: number,
): FilterBarState {
  const trimmed = value.trim();
  const isEmpty = trimmed.length === 0;
  const parsed = parseFilter(value);
  const suggestions = getFilterSuggestions(value, cursor).slice(
    0,
    Math.max(0, maxChips),
  );

  return {
    value,
    ok: isEmpty || (parsed.ast !== null && parsed.diagnostics.length === 0),
    isEmpty,
    diagnostics: isEmpty ? [] : parsed.diagnostics,
    suggestions,
  };
}

function formatDiagnostic(diag: FilterDiagnostic): string {
  return `Syntax error [${diag.start}..${diag.end}]: ${diag.message}`;
}

/**
 * Splices an autocomplete suggestion into the current filter expression and
 * returns the resulting string and updated caret position.
 */
//bsq:future-use gofastercloud/wasmshark#4
export function applyFilterSuggestionText(
  currentValue: string,
  suggestion: FilterSuggestion,
): { readonly value: string; readonly cursor: number } {
  const start = Math.max(0, Math.min(currentValue.length, suggestion.replaceStart));
  const end = Math.max(start, Math.min(currentValue.length, suggestion.replaceEnd));
  const before = currentValue.slice(0, start);
  const after = currentValue.slice(end);
  const needsTrailingSpace =
    after.length === 0 && suggestion.kind !== 'value';
  const inserted = needsTrailingSpace
    ? `${suggestion.insertText} `
    : suggestion.insertText;
  const nextValue = `${before}${inserted}${after}`;
  const nextCursor = before.length + inserted.length;
  return { value: nextValue, cursor: nextCursor };
}

/**
 * Creates a pure, prop/callback-driven display-filter bar backed by `web/src/filter/`
 * with live syntax validation, inline error span messaging, and clickable
 * autocomplete suggestion chips.
 */
//bsq:future-use gofastercloud/wasmshark#4
export function createFilterBar(
  container: HTMLElement,
  options: FilterBarOptions = {},
): FilterBarHandle {
  const doc = options.doc ?? document;
  let maxChips = options.maxChips ?? DEFAULT_MAX_CHIPS;
  let disposed = false;

  const initialValue = options.value ?? '';
  let state = evaluateFilterState(initialValue, initialValue.length, maxChips);

  const root = doc.createElement('section');
  root.className = 'inspector-filter-bar';
  root.setAttribute('aria-label', 'Display filter');

  const form = doc.createElement('form');
  form.className = 'filter-bar-form';

  const input = doc.createElement('input');
  input.type = 'text';
  input.className = 'filter-input';
  input.placeholder = options.placeholder ?? DEFAULT_PLACEHOLDER;
  input.value = initialValue;
  input.setAttribute('aria-label', 'Display filter expression');
  input.setAttribute('autocomplete', 'off');
  input.setAttribute('spellcheck', 'false');

  const statusBadge = doc.createElement('span');
  statusBadge.className = 'filter-status';
  statusBadge.setAttribute('aria-live', 'polite');

  const clearButton = doc.createElement('button');
  clearButton.type = 'button';
  clearButton.className = 'filter-clear-button';
  clearButton.textContent = 'Clear';
  clearButton.setAttribute('aria-label', 'Clear display filter');

  form.append(input, statusBadge, clearButton);

  const errorBanner = doc.createElement('div');
  errorBanner.className = 'filter-error';
  errorBanner.setAttribute('role', 'alert');

  const chipsContainer = doc.createElement('div');
  chipsContainer.className = 'filter-chips';
  chipsContainer.setAttribute('role', 'listbox');
  chipsContainer.setAttribute('aria-label', 'Filter autocomplete suggestions');

  root.append(form, errorBanner, chipsContainer);
  container.append(root);

  const renderState = (): void => {
    input.value = state.value;
    clearButton.hidden = state.value.length === 0;

    if (state.isEmpty) {
      statusBadge.dataset.status = 'empty';
      statusBadge.textContent = 'Ready';
      input.setAttribute('aria-invalid', 'false');
    } else if (state.ok) {
      statusBadge.dataset.status = 'valid';
      statusBadge.textContent = 'Valid';
      input.setAttribute('aria-invalid', 'false');
    } else {
      statusBadge.dataset.status = 'invalid';
      statusBadge.textContent = 'Invalid';
      input.setAttribute('aria-invalid', 'true');
    }

    const primaryDiag = state.diagnostics[0];
    if (!state.ok && primaryDiag !== undefined) {
      errorBanner.hidden = false;
      errorBanner.textContent = formatDiagnostic(primaryDiag);
      errorBanner.dataset.spanStart = String(primaryDiag.start);
      errorBanner.dataset.spanEnd = String(primaryDiag.end);
    } else {
      errorBanner.hidden = true;
      errorBanner.textContent = '';
      delete errorBanner.dataset.spanStart;
      delete errorBanner.dataset.spanEnd;
    }

    const chipElements: HTMLButtonElement[] = [];
    for (const suggestion of state.suggestions) {
      const chip = doc.createElement('button');
      chip.type = 'button';
      chip.className = `filter-chip filter-chip--${suggestion.kind}`;
      chip.textContent = suggestion.label;
      chip.title = suggestion.detail;
      chip.dataset.kind = suggestion.kind;
      chip.setAttribute('role', 'option');
      chip.addEventListener('click', () => {
        if (!disposed) {
          applySuggestion(suggestion);
        }
      });
      chipElements.push(chip);
    }
    chipsContainer.replaceChildren(...chipElements);
    chipsContainer.hidden = chipElements.length === 0;
  };

  const commitValue = (
    nextValue: string,
    cursor: number,
    notify: boolean,
  ): void => {
    state = evaluateFilterState(nextValue, cursor, maxChips);
    renderState();
    if (notify) {
      options.onChange?.(state);
    }
  };

  const applySuggestion = (suggestion: FilterSuggestion): void => {
    const applied = applyFilterSuggestionText(state.value, suggestion);
    commitValue(applied.value, applied.cursor, true);
    if (typeof input.setSelectionRange === 'function') {
      input.setSelectionRange(applied.cursor, applied.cursor);
    }
    if (typeof input.focus === 'function') {
      input.focus();
    }
  };

  const onInput = (): void => {
    if (disposed) {
      return;
    }
    const cursor =
      typeof input.selectionStart === 'number'
        ? input.selectionStart
        : input.value.length;
    commitValue(input.value, cursor, true);
  };

  const onFormSubmit = (event: Event): void => {
    event.preventDefault();
    if (disposed) {
      return;
    }
    options.onSubmit?.(state);
  };

  const onClearClick = (): void => {
    if (disposed) {
      return;
    }
    commitValue('', 0, true);
    if (typeof input.focus === 'function') {
      input.focus();
    }
  };

  input.addEventListener('input', onInput);
  form.addEventListener('submit', onFormSubmit);
  clearButton.addEventListener('click', onClearClick);

  renderState();

  return {
    root,
    getState: () => state,
    setValue: (value: string, cursor = value.length) => {
      if (!disposed) {
        commitValue(value, cursor, false);
      }
    },
    applySuggestion,
    update: (props) => {
      if (disposed) {
        return;
      }
      if (props.placeholder !== undefined) {
        input.placeholder = props.placeholder;
      }
      if (props.maxChips !== undefined) {
        maxChips = props.maxChips;
      }
      const nextValue = props.value !== undefined ? props.value : state.value;
      commitValue(nextValue, nextValue.length, false);
    },
    dispose: () => {
      if (disposed) {
        return;
      }
      disposed = true;
      input.removeEventListener('input', onInput);
      form.removeEventListener('submit', onFormSubmit);
      clearButton.removeEventListener('click', onClearClick);
      root.remove();
    },
  };
}
