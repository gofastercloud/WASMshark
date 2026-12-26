import { AsnTrie, type AsnResolver, type ImportAsnResult } from '../../asn/index.ts';

/** Snapshot of the local ASN table state managed by {@link AsnImportControl}. */
export interface AsnImportState {
  readonly sourceName: string | null;
  readonly activePrefixCount: number;
  readonly importedCount: number;
  readonly skippedCount: number;
  readonly truncated: boolean;
  readonly isCustom: boolean;
}

/** Configuration options for {@link createAsnImportControl}. */
export interface AsnImportControlOptions {
  readonly resolver: AsnResolver;
  readonly doc?: Document;
  readonly onChange?: (state: AsnImportState, result?: ImportAsnResult) => void;
  readonly onError?: (message: string) => void;
}

/** Imperative handle returned by {@link createAsnImportControl}. */
export interface AsnImportControlHandle {
  readonly root: HTMLElement;
  importText(text: string, sourceName?: string): ImportAsnResult;
  importFile(file: File): Promise<ImportAsnResult>;
  reset(): void;
  getState(): AsnImportState;
  dispose(): void;
}

/**
 * Creates a strictly client-side local CSV/TSV ASN table import control backed
 * by {@link AsnResolver} with imported-prefix counts and reset-to-default.
 */
export function createAsnImportControl(
  container: HTMLElement,
  options: AsnImportControlOptions,
): AsnImportControlHandle {
  const doc = options.doc ?? document;
  const { resolver } = options;
  let disposed = false;

  let state: AsnImportState = {
    sourceName: null,
    activePrefixCount: resolver.size,
    importedCount: 0,
    skippedCount: 0,
    truncated: false,
    isCustom: false,
  };

  const root = doc.createElement('section');
  root.className = 'asn-import-control';
  root.setAttribute('aria-label', 'Local ASN table import');

  const headerRow = doc.createElement('div');
  headerRow.className = 'asn-import-header';

  const titleEl = doc.createElement('span');
  titleEl.className = 'asn-import-title';
  titleEl.textContent = 'ASN Table (Offline)';

  const countEl = doc.createElement('span');
  countEl.className = 'asn-import-count';

  headerRow.append(titleEl, countEl);

  const dropArea = doc.createElement('div');
  dropArea.className = 'asn-drop-area';
  dropArea.tabIndex = 0;

  const statusEl = doc.createElement('span');
  statusEl.className = 'asn-import-status';

  const actionsEl = doc.createElement('div');
  actionsEl.className = 'asn-import-actions';

  const fileLabel = doc.createElement('label');
  fileLabel.className = 'asn-file-label';
  fileLabel.textContent = 'Import CSV/TSV';

  const fileInput = doc.createElement('input');
  fileInput.type = 'file';
  fileInput.className = 'file-picker-input';
  fileInput.accept = '.csv,.tsv,text/csv,text/tab-separated-values';
  fileLabel.append(fileInput);

  const resetBtn = doc.createElement('button');
  resetBtn.type = 'button';
  resetBtn.className = 'asn-reset-button';
  resetBtn.textContent = 'Reset to default';

  actionsEl.append(fileLabel, resetBtn);
  dropArea.append(statusEl, actionsEl);
  root.append(headerRow, dropArea);
  container.append(root);

  const render = (): void => {
    countEl.textContent = `${state.activePrefixCount} prefixes${
      state.isCustom ? ` (+${state.importedCount} imported)` : ''
    }`;

    if (state.isCustom && state.sourceName) {
      const notes: string[] = [];
      if (state.skippedCount > 0) {
        notes.push(`${state.skippedCount} skipped`);
      }
      if (state.truncated) {
        notes.push('truncated');
      }
      const suffix = notes.length > 0 ? ` (${notes.join(', ')})` : '';
      statusEl.textContent = `Loaded: ${state.sourceName}${suffix}`;
    } else {
      statusEl.textContent =
        'Built-in offline table — drop CSV/TSV here or choose file';
    }

    resetBtn.disabled = !state.isCustom;
  };

  const emptyImportResult = (): ImportAsnResult => ({
    trie: new AsnTrie(),
    importedCount: 0,
    skippedCount: 0,
    truncated: false,
    diagnostics: [],
  });

  const importText = (
    text: string,
    sourceName: string = 'custom-asn.csv',
  ): ImportAsnResult => {
    if (disposed) {
      return emptyImportResult();
    }
    const result = resolver.importTable(text);
    state = {
      sourceName,
      activePrefixCount: resolver.size,
      importedCount: result.importedCount,
      skippedCount: result.skippedCount,
      truncated: result.truncated,
      isCustom: true,
    };
    render();
    options.onChange?.(state, result);
    return result;
  };

  const importFile = async (file: File): Promise<ImportAsnResult> => {
    if (disposed) {
      return emptyImportResult();
    }
    const text = await file.text();
    if (disposed) {
      return emptyImportResult();
    }
    return importText(text, file.name);
  };

  const reset = (): void => {
    if (disposed) {
      return;
    }
    resolver.reset();
    state = {
      sourceName: null,
      activePrefixCount: resolver.size,
      importedCount: 0,
      skippedCount: 0,
      truncated: false,
      isCustom: false,
    };
    fileInput.value = '';
    render();
    options.onChange?.(state);
  };

  const onFileChange = (): void => {
    const file = fileInput.files?.[0];
    if (!file || disposed) {
      return;
    }
    void importFile(file).catch((err: unknown) => {
      const msg = err instanceof Error ? err.message : 'Failed to read ASN file';
      options.onError?.(msg);
    });
  };

  const onDragOver = (event: Event): void => {
    event.preventDefault();
    dropArea.classList.add('asn-drop-area--active');
  };

  const onDragLeave = (): void => {
    dropArea.classList.remove('asn-drop-area--active');
  };

  const onDrop = (event: Event): void => {
    event.preventDefault();
    dropArea.classList.remove('asn-drop-area--active');
    const dragEvent = event as DragEvent;
    const file = dragEvent.dataTransfer?.files?.[0];
    if (!file || disposed) {
      return;
    }
    void importFile(file).catch((err: unknown) => {
      const msg = err instanceof Error ? err.message : 'Failed to read ASN file';
      options.onError?.(msg);
    });
  };

  const onResetClick = (): void => {
    if (!disposed) {
      reset();
    }
  };

  fileInput.addEventListener('change', onFileChange);
  dropArea.addEventListener('dragover', onDragOver);
  dropArea.addEventListener('dragleave', onDragLeave);
  dropArea.addEventListener('drop', onDrop);
  resetBtn.addEventListener('click', onResetClick);

  render();

  return {
    root,
    importText,
    importFile,
    reset,
    getState: () => state,
    dispose: () => {
      if (disposed) {
        return;
      }
      disposed = true;
      fileInput.removeEventListener('change', onFileChange);
      dropArea.removeEventListener('dragover', onDragOver);
      dropArea.removeEventListener('dragleave', onDragLeave);
      dropArea.removeEventListener('drop', onDrop);
      resetBtn.removeEventListener('click', onResetClick);
      root.remove();
    },
  };
}
