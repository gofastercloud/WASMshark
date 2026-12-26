import { SAMPLE_CAPTURES, type SampleCapture } from '../samples/index.ts';
import type { WasmWorkerClient } from '../worker/client.ts';
import type { CaptureIndex, DissectedCapture } from '../worker/types.ts';
import {
  DEFAULT_MAX_CAPTURE_BYTES,
  SOFT_WARN_CAPTURE_BYTES,
  validateCapture,
  validateCaptureMeta,
} from './validate.ts';

export type IntakeStatus = 'idle' | 'loading' | 'ready' | 'error';

export interface IntakeState {
  readonly status: IntakeStatus;
  readonly filename?: string;
  readonly byteLength?: number;
  readonly result?: CaptureIndex;
  readonly errorMessage?: string;
  readonly warningMessage?: string;
}

export interface IntakeViewOptions {
  readonly client: Pick<WasmWorkerClient, 'parseCapture'> &
    Partial<Pick<WasmWorkerClient, 'dissectCapture'>>;
  readonly samples?: readonly SampleCapture[];
  readonly maxBytes?: number;
  readonly softWarnBytes?: number;
  readonly doc?: Document;
  readonly onParsed?: (
    result: CaptureIndex,
    meta: { readonly filename: string; readonly byteLength: number },
  ) => void;
  readonly onDissected?: (
    result: DissectedCapture,
    meta: { readonly filename: string; readonly byteLength: number },
  ) => void;
}

export interface IntakeViewHandle {
  readonly root: HTMLElement;
  loadFile(file: File): Promise<void>;
  loadSample(sample: SampleCapture): Promise<void>;
  getState(): IntakeState;
  dispose(): void;
}

/** Formats a byte count into a human-readable IEC size string. */
export function formatByteSize(bytes: number): string {
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  const units = ['KiB', 'MiB', 'GiB'];
  let value = bytes / 1024;
  let unitIdx = 0;
  while (value >= 1024 && unitIdx < units.length - 1) {
    value /= 1024;
    unitIdx += 1;
  }
  return `${value.toFixed(1)} ${units[unitIdx]}`;
}

function toOwnedArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  if (
    bytes.buffer instanceof ArrayBuffer &&
    bytes.byteOffset === 0 &&
    bytes.byteLength === bytes.buffer.byteLength
  ) {
    return bytes.buffer;
  }
  return bytes.slice().buffer;
}

const HIGHLIGHT_PROTOCOL_PATTERN =
  /\b(PQC|QUIC|TLS\s*1\.[0-3]|TLS|DNS|HTTP|TCP|UDP|ARP|ICMP)\b/gi;

function extractHighlightPills(
  highlights: readonly string[],
  maxPills = 4,
): string[] {
  const pills: string[] = [];
  const seen = new Set<string>();

  const addPill = (label: string): void => {
    const normalized = label.trim().replace(/\s+/g, ' ');
    if (normalized.length === 0) {
      return;
    }
    const key = normalized.toUpperCase();
    if (seen.has(key) || pills.length >= maxPills) {
      return;
    }
    seen.add(key);
    pills.push(normalized);
  };

  for (const highlight of highlights) {
    if (pills.length >= maxPills) {
      break;
    }
    const matches = highlight.match(HIGHLIGHT_PROTOCOL_PATTERN);
    if (matches && matches.length > 0) {
      for (const match of matches) {
        addPill(match.toUpperCase());
      }
      continue;
    }
    const trimmed = highlight.trim();
    if (trimmed.length > 0) {
      addPill(trimmed.length <= 24 ? trimmed : `${trimmed.slice(0, 21)}...`);
    }
  }

  return pills;
}

function createSummaryRow(
  doc: Document,
  label: string,
): { row: HTMLDivElement; valueEl: HTMLElement } {
  const row = doc.createElement('div');
  row.className = 'summary-item';

  const dt = doc.createElement('dt');
  dt.className = 'summary-label';
  dt.textContent = label;

  const dd = doc.createElement('dd');
  dd.className = 'summary-value';

  row.append(dt, dd);
  return { row, valueEl: dd };
}

/**
 * Creates and mounts the framework-free, CSP-safe capture intake UI into `container`.
 */
export function createIntakeView(
  container: HTMLElement,
  options: IntakeViewOptions,
): IntakeViewHandle {
  const doc = options.doc ?? document;
  const samples = options.samples ?? SAMPLE_CAPTURES;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_CAPTURE_BYTES;
  const softWarnBytes = options.softWarnBytes ?? SOFT_WARN_CAPTURE_BYTES;

  let state: IntakeState = { status: 'idle' };
  let activeRequestId = 0;
  let disposed = false;

  const root = doc.createElement('section');
  root.className = 'intake-panel';
  root.setAttribute('aria-label', 'Capture intake');

  // Drop zone + file picker
  const dropZone = doc.createElement('div');
  dropZone.className = 'drop-zone';
  dropZone.setAttribute('role', 'region');
  dropZone.setAttribute('aria-label', 'Packet capture drop zone');
  dropZone.tabIndex = 0;

  const radarRing = doc.createElement('div');
  radarRing.className = 'drop-zone-radar';
  radarRing.setAttribute('aria-hidden', 'true');

  const dropTitle = doc.createElement('p');
  dropTitle.className = 'drop-zone-title';
  dropTitle.textContent = 'Drop a .pcap or .pcapng capture file here';

  const dropHint = doc.createElement('p');
  dropHint.className = 'drop-zone-hint';
  dropHint.textContent =
    'All packet bytes stay local in your browser. Zero network uploads.';

  const fileLabel = doc.createElement('label');
  fileLabel.className = 'file-picker-label';
  fileLabel.textContent = 'Choose Capture File';

  const fileInput = doc.createElement('input');
  fileInput.type = 'file';
  fileInput.accept = '.pcap,.pcapng';
  fileInput.className = 'file-picker-input';
  fileInput.setAttribute('aria-label', 'Choose a .pcap or .pcapng file');

  fileLabel.append(fileInput);
  dropZone.append(radarRing, dropTitle, dropHint, fileLabel);

  // One-click sample buttons
  const samplesSection = doc.createElement('div');
  samplesSection.className = 'samples-section';

  const samplesHeading = doc.createElement('h2');
  samplesHeading.className = 'section-heading';
  samplesHeading.textContent = 'Sample Captures';

  const samplesList = doc.createElement('div');
  samplesList.className = 'samples-list';

  const sampleButtons: Array<{
    button: HTMLButtonElement;
    handler: () => void;
  }> = [];

  for (const sample of samples) {
    const btn = doc.createElement('button');
    btn.type = 'button';
    btn.className = 'sample-button';
    btn.setAttribute('data-sample-id', sample.id);

    const nameSpan = doc.createElement('span');
    nameSpan.className = 'sample-name';
    nameSpan.textContent = sample.name;

    const metaSpan = doc.createElement('span');
    metaSpan.className = 'sample-meta sample-pills';

    const formatPill = doc.createElement('span');
    formatPill.className = 'sample-pill sample-pill--format';
    formatPill.textContent = sample.format.toUpperCase();
    metaSpan.append(formatPill);

    if (sample.packetCount !== undefined) {
      const countPill = doc.createElement('span');
      countPill.className = 'sample-pill sample-pill--count';
      const plural = sample.packetCount === 1 ? 'packet' : 'packets';
      countPill.textContent = `${sample.packetCount} ${plural}`;
      metaSpan.append(countPill);
    }

    if (sample.highlights && sample.highlights.length > 0) {
      for (const label of extractHighlightPills(sample.highlights)) {
        const highlightPill = doc.createElement('span');
        highlightPill.className = 'sample-pill sample-pill--highlight';
        highlightPill.textContent = label;
        metaSpan.append(highlightPill);
      }
    }

    const descSpan = doc.createElement('span');
    descSpan.className = 'sample-desc';
    descSpan.textContent = sample.description;

    btn.append(nameSpan, metaSpan, descSpan);
    const handler = (): void => {
      void loadSample(sample);
    };
    btn.addEventListener('click', handler);
    sampleButtons.push({ button: btn, handler });
    samplesList.append(btn);
  }

  samplesSection.append(samplesHeading, samplesList);

  // Status banners
  const loadingBanner = doc.createElement('div');
  loadingBanner.className = 'status-banner status-banner--loading';
  loadingBanner.setAttribute('role', 'status');
  loadingBanner.setAttribute('aria-live', 'polite');
  loadingBanner.hidden = true;

  const warningBanner = doc.createElement('div');
  warningBanner.className = 'status-banner status-banner--warning';
  warningBanner.setAttribute('role', 'status');
  warningBanner.setAttribute('aria-live', 'polite');
  warningBanner.hidden = true;

  const errorBanner = doc.createElement('div');
  errorBanner.className = 'status-banner status-banner--error';
  errorBanner.setAttribute('role', 'alert');
  errorBanner.setAttribute('aria-live', 'assertive');
  errorBanner.hidden = true;

  const errorText = doc.createElement('span');
  errorText.className = 'error-message';

  const dismissBtn = doc.createElement('button');
  dismissBtn.type = 'button';
  dismissBtn.className = 'dismiss-button';
  dismissBtn.textContent = 'Dismiss';

  errorBanner.append(errorText, dismissBtn);

  // Parse summary card
  const summarySection = doc.createElement('section');
  summarySection.className = 'parse-summary';
  summarySection.setAttribute('aria-label', 'Capture summary');
  summarySection.hidden = true;

  const summaryHeading = doc.createElement('h2');
  summaryHeading.className = 'section-heading';
  summaryHeading.textContent = 'Capture Summary';

  const summaryGrid = doc.createElement('dl');
  summaryGrid.className = 'summary-grid';

  const fileRow = createSummaryRow(doc, 'File');
  const formatRow = createSummaryRow(doc, 'Format');
  const sizeRow = createSummaryRow(doc, 'Size');
  const packetRow = createSummaryRow(doc, 'Packets');

  summaryGrid.append(fileRow.row, formatRow.row, sizeRow.row, packetRow.row);
  summarySection.append(summaryHeading, summaryGrid);

  root.append(
    dropZone,
    samplesSection,
    loadingBanner,
    warningBanner,
    errorBanner,
    summarySection,
  );
  container.replaceChildren(root);

  function renderState(next: IntakeState): void {
    state = next;
    loadingBanner.hidden = next.status !== 'loading';
    warningBanner.hidden = !next.warningMessage;
    warningBanner.textContent = next.warningMessage ?? '';
    errorBanner.hidden = next.status !== 'error';
    summarySection.hidden = next.status !== 'ready';

    if (next.status === 'loading') {
      loadingBanner.textContent = `Parsing ${next.filename ?? 'capture'}...`;
    } else if (next.status === 'error') {
      errorText.textContent = next.errorMessage ?? 'Failed to parse capture.';
    } else if (next.status === 'ready' && next.result) {
      const { result, filename = '', byteLength = 0 } = next;
      fileRow.valueEl.textContent = filename;
      formatRow.valueEl.textContent = result.format.toUpperCase();
      sizeRow.valueEl.textContent = `${formatByteSize(byteLength)} (${byteLength} bytes)`;
      const plural = result.packetCount === 1 ? 'packet' : 'packets';
      const truncSuffix = result.truncated ? ' (truncated)' : '';
      packetRow.valueEl.textContent = `${result.packetCount} ${plural}${truncSuffix}`;
    }
  }

  async function parseValidatedBytes(
    requestId: number,
    filename: string,
    bytes: Uint8Array,
  ): Promise<void> {
    const validation = validateCapture(filename, bytes, {
      maxBytes,
      softWarnBytes,
    });
    if (!validation.ok) {
      if (!disposed && requestId === activeRequestId) {
        renderState({
          status: 'error',
          filename,
          errorMessage: validation.message,
        });
      }
      return;
    }

    const byteLength = bytes.byteLength;
    const warningMessage = validation.warning;
    const buffer = toOwnedArrayBuffer(bytes);
    const meta = { filename, byteLength };
    try {
      if (options.client.dissectCapture && options.onDissected) {
        const dissected = await options.client.dissectCapture(buffer);
        if (disposed || requestId !== activeRequestId) {
          return;
        }
        renderState({
          status: 'ready',
          filename,
          byteLength,
          result: dissected.index,
          ...(warningMessage !== undefined ? { warningMessage } : {}),
        });
        options.onDissected(dissected, meta);
        options.onParsed?.(dissected.index, meta);
        return;
      }

      const result = await options.client.parseCapture(buffer);
      if (disposed || requestId !== activeRequestId) {
        return;
      }
      renderState({
        status: 'ready',
        filename,
        byteLength,
        result,
        ...(warningMessage !== undefined ? { warningMessage } : {}),
      });
      options.onParsed?.(result, meta);
    } catch (err) {
      if (disposed || requestId !== activeRequestId) {
        return;
      }
      const message = err instanceof Error ? err.message : String(err);
      renderState({
        status: 'error',
        filename,
        errorMessage: message,
      });
    }
  }

  async function loadFile(file: File): Promise<void> {
    if (disposed) {
      return;
    }
    activeRequestId += 1;
    const requestId = activeRequestId;

    const meta = validateCaptureMeta(file.name, file.size, {
      maxBytes,
      softWarnBytes,
    });
    if (!meta.ok) {
      renderState({
        status: 'error',
        filename: file.name,
        errorMessage: meta.message,
      });
      return;
    }

    renderState({
      status: 'loading',
      filename: file.name,
      byteLength: file.size,
      ...(meta.warning !== undefined ? { warningMessage: meta.warning } : {}),
    });

    try {
      const buffer = await file.arrayBuffer();
      if (disposed || requestId !== activeRequestId) {
        return;
      }
      await parseValidatedBytes(requestId, file.name, new Uint8Array(buffer));
    } catch (err) {
      if (disposed || requestId !== activeRequestId) {
        return;
      }
      const message = err instanceof Error ? err.message : String(err);
      renderState({
        status: 'error',
        filename: file.name,
        errorMessage: message,
      });
    }
  }

  async function loadSample(sample: SampleCapture): Promise<void> {
    if (disposed) {
      return;
    }
    activeRequestId += 1;
    const requestId = activeRequestId;

    renderState({
      status: 'loading',
      filename: sample.filename,
    });

    try {
      const bytes = sample.generate();
      if (disposed || requestId !== activeRequestId) {
        return;
      }
      await parseValidatedBytes(requestId, sample.filename, bytes);
    } catch (err) {
      if (disposed || requestId !== activeRequestId) {
        return;
      }
      const message = err instanceof Error ? err.message : String(err);
      renderState({
        status: 'error',
        filename: sample.filename,
        errorMessage: message,
      });
    }
  }

  const onDragEnterOrOver = (event: Event): void => {
    event.preventDefault();
    dropZone.classList.add('drop-zone--active');
  };

  const onDragLeave = (): void => {
    dropZone.classList.remove('drop-zone--active');
  };

  const onDrop = (event: Event): void => {
    event.preventDefault();
    dropZone.classList.remove('drop-zone--active');
    const dragEvent = event as DragEvent;
    const file = dragEvent.dataTransfer?.files?.[0];
    if (file) {
      void loadFile(file);
    }
  };

  const onDropZoneKeyDown = (event: Event): void => {
    const keyEvent = event as KeyboardEvent;
    if (
      event.target === dropZone &&
      (keyEvent.key === 'Enter' || keyEvent.key === ' ')
    ) {
      event.preventDefault();
      fileInput.click();
    }
  };

  const onFileChange = (): void => {
    const file = fileInput.files?.[0];
    fileInput.value = '';
    if (file) {
      void loadFile(file);
    }
  };

  const onDismissError = (): void => {
    renderState({ status: 'idle' });
  };

  dropZone.addEventListener('dragenter', onDragEnterOrOver);
  dropZone.addEventListener('dragover', onDragEnterOrOver);
  dropZone.addEventListener('dragleave', onDragLeave);
  dropZone.addEventListener('drop', onDrop);
  dropZone.addEventListener('keydown', onDropZoneKeyDown);
  fileInput.addEventListener('change', onFileChange);
  dismissBtn.addEventListener('click', onDismissError);

  return {
    root,
    loadFile,
    loadSample,
    getState: () => state,
    dispose(): void {
      if (disposed) {
        return;
      }
      disposed = true;
      activeRequestId += 1;
      dropZone.removeEventListener('dragenter', onDragEnterOrOver);
      dropZone.removeEventListener('dragover', onDragEnterOrOver);
      dropZone.removeEventListener('dragleave', onDragLeave);
      dropZone.removeEventListener('drop', onDrop);
      dropZone.removeEventListener('keydown', onDropZoneKeyDown);
      fileInput.removeEventListener('change', onFileChange);
      dismissBtn.removeEventListener('click', onDismissError);
      for (const entry of sampleButtons) {
        entry.button.removeEventListener('click', entry.handler);
      }
    },
  };
}
