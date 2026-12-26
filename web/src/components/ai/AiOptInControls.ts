import {
  LOCAL_AI_MODEL_MANIFEST,
  type ClearModelCacheResult,
  type DownloadProgress,
  type LocalAiClient,
  type LocalAiStatus,
} from '../../ai/runtime/index.ts';

/** Configuration options for {@link createAiOptInControls}. */
export interface AiOptInControlsOptions {
  readonly client: LocalAiClient;
  readonly doc?: Document;
  readonly onStatusChange?: (status: LocalAiStatus) => void;
  readonly onCacheCleared?: (result: ClearModelCacheResult) => void;
}

/** Imperative handle returned by {@link createAiOptInControls}. */
export interface AiOptInControlsHandle {
  readonly root: HTMLElement;
  getStatus(): LocalAiStatus;
  enable(): Promise<LocalAiStatus>;
  clearCache(): Promise<ClearModelCacheResult>;
  dispose(): void;
}

function computeProgressPercent(progress: DownloadProgress | null): number | null {
  if (!progress) {
    return null;
  }
  if (typeof progress.progress === 'number' && Number.isFinite(progress.progress)) {
    const normalized = progress.progress <= 1 && progress.progress > 0
      ? progress.progress * 100
      : progress.progress;
    return Math.max(0, Math.min(100, Math.round(normalized)));
  }
  if (
    typeof progress.loaded === 'number' &&
    typeof progress.total === 'number' &&
    progress.total > 0
  ) {
    return Math.max(0, Math.min(100, Math.round((progress.loaded / progress.total) * 100)));
  }
  return null;
}

function formatProgressLabel(progress: DownloadProgress | null): string {
  if (!progress) {
    return 'Preparing model download…';
  }
  const pct = computeProgressPercent(progress);
  const parts: string[] = [];
  if (pct !== null) {
    parts.push(`${pct}%`);
  }
  if (progress.file) {
    parts.push(progress.file);
  }
  if (
    typeof progress.loaded === 'number' &&
    typeof progress.total === 'number' &&
    progress.total > 0
  ) {
    const loadedMb = (progress.loaded / (1024 * 1024)).toFixed(1);
    const totalMb = (progress.total / (1024 * 1024)).toFixed(1);
    parts.push(`${loadedMb} / ${totalMb} MB`);
  } else if (
    typeof progress.loaded === 'number' &&
    Number.isFinite(progress.loaded) &&
    progress.loaded >= 0
  ) {
    parts.push(
      progress.loaded >= 1024 * 1024
        ? `${(progress.loaded / (1024 * 1024)).toFixed(1)} MB`
        : `${Math.round(progress.loaded)} B`,
    );
  }
  if (parts.length === 0) {
    return progress.status || 'Downloading…';
  }
  return parts.join(' · ');
}

function formatBackendLabel(status: LocalAiStatus): string {
  if (status.backend === 'webgpu') {
    return 'WebGPU';
  }
  if (status.backend === 'wasm') {
    return 'WASM';
  }
  return 'Off (Heuristic)';
}

function formatStatusText(status: LocalAiStatus): string {
  switch (status.state) {
    case 'idle':
      return 'On-device AI off — Deterministic Heuristic insights active.';
    case 'downloading':
      return 'Downloading model weights into browser Cache Storage…';
    case 'ready':
      return `Ready (${status.backend === 'webgpu' ? 'WebGPU' : 'WASM'} backend)`;
    case 'inferring':
      return `Generating on-device analysis (${status.backend === 'webgpu' ? 'WebGPU' : 'WASM'})…`;
    case 'error':
      return status.error || 'Local AI initialization failed.';
    case 'unsupported':
      return status.error || 'Local AI is unsupported in this browser.';
  }
}

/**
 * Creates explicit opt-in controls for the on-device micro-LLM runtime.
 * Displays transparent model size (~112-130 MB) prior to consent and never
 * triggers `enableLocalAI()` on mount.
 */
export function createAiOptInControls(
  container: HTMLElement,
  options: AiOptInControlsOptions,
): AiOptInControlsHandle {
  const doc = options.doc ?? document;
  const { client } = options;
  let disposed = false;
  let isClearing = false;

  const root = doc.createElement('section');
  root.className = 'ai-optin-controls';
  root.setAttribute('aria-label', 'Local AI controls');

  const headerRow = doc.createElement('div');
  headerRow.className = 'ai-optin-header';

  const titleEl = doc.createElement('span');
  titleEl.className = 'ai-optin-title';
  titleEl.textContent = 'On-Device AI Analyst';

  const backendBadge = doc.createElement('span');
  backendBadge.className = 'ai-backend-badge';

  headerRow.append(titleEl, backendBadge);

  const consentEl = doc.createElement('div');
  consentEl.className = 'ai-optin-consent';

  const modelNameEl = doc.createElement('span');
  modelNameEl.className = 'ai-model-name';

  const sizeEl = doc.createElement('span');
  sizeEl.className = 'ai-model-size';

  const descEl = doc.createElement('p');
  descEl.className = 'ai-model-description';

  const originsEl = doc.createElement('p');
  originsEl.className = 'ai-model-origins';

  consentEl.append(modelNameEl, sizeEl, descEl, originsEl);

  const statusEl = doc.createElement('div');
  statusEl.className = 'ai-status-text';

  const diagnosticEl = doc.createElement('div');
  diagnosticEl.className = 'ai-status-diagnostic';
  diagnosticEl.hidden = true;
  diagnosticEl.setAttribute('role', 'status');

  const progressContainer = doc.createElement('div');
  progressContainer.className = 'ai-progress-container';
  progressContainer.hidden = true;

  const progressTrack = doc.createElement('div');
  progressTrack.className = 'ai-progress-track';

  const progressBar = doc.createElement('div');
  progressBar.className = 'ai-progress-bar';
  progressBar.setAttribute('role', 'progressbar');
  progressBar.setAttribute('aria-valuemin', '0');
  progressBar.setAttribute('aria-valuemax', '100');

  const progressLabel = doc.createElement('span');
  progressLabel.className = 'ai-progress-label';

  progressTrack.append(progressBar);
  progressContainer.append(progressTrack, progressLabel);

  const actionsRow = doc.createElement('div');
  actionsRow.className = 'ai-optin-actions';

  const enableBtn = doc.createElement('button');
  enableBtn.type = 'button';
  enableBtn.className = 'ai-enable-button';
  enableBtn.textContent = 'Enable Local AI (WebGPU)';

  const clearBtn = doc.createElement('button');
  clearBtn.type = 'button';
  clearBtn.className = 'ai-clear-cache-button';
  clearBtn.textContent = 'Clear Cached Model';

  actionsRow.append(enableBtn, clearBtn);
  root.append(
    headerRow,
    consentEl,
    statusEl,
    diagnosticEl,
    progressContainer,
    actionsRow,
  );
  container.append(root);

  const render = (status: LocalAiStatus): void => {
    const manifest = status.model ?? LOCAL_AI_MODEL_MANIFEST;
    modelNameEl.textContent = manifest.displayName;
    sizeEl.textContent = `Download size: ${manifest.approxSizeLabel}`;
    descEl.textContent = manifest.description;
    originsEl.textContent = `Contacted only after opt-in: Hugging Face (${manifest.allowedHosts.join(', ')}).`;

    backendBadge.textContent = formatBackendLabel(status);
    backendBadge.dataset.backend = status.backend ?? 'none';
    backendBadge.className = `ai-backend-badge ai-backend-badge--${
      status.backend ?? 'idle'
    }`;

    statusEl.textContent = formatStatusText(status);
    statusEl.dataset.state = status.state;

    if (status.diagnostic) {
      diagnosticEl.hidden = false;
      diagnosticEl.textContent = status.diagnostic.message;
      diagnosticEl.dataset.code = status.diagnostic.code;
      diagnosticEl.dataset.severity = status.diagnostic.severity;
      diagnosticEl.className = `ai-status-diagnostic ai-status-diagnostic--${status.diagnostic.severity}`;
    } else {
      diagnosticEl.hidden = true;
      diagnosticEl.textContent = '';
      delete diagnosticEl.dataset.code;
      delete diagnosticEl.dataset.severity;
      diagnosticEl.className = 'ai-status-diagnostic';
    }

    const isDownloading = status.state === 'downloading';
    progressContainer.hidden = !isDownloading;
    if (isDownloading) {
      const pct = computeProgressPercent(status.progress);
      progressBar.style.width = `${pct ?? 0}%`;
      progressBar.setAttribute('aria-valuenow', String(pct ?? 0));
      progressLabel.textContent = formatProgressLabel(status.progress);
    } else {
      progressBar.style.width = '0%';
      progressLabel.textContent = '';
    }

    enableBtn.disabled =
      isClearing ||
      status.state === 'downloading' ||
      status.state === 'ready' ||
      status.state === 'inferring';
    clearBtn.disabled = isClearing;
  };

  const enable = async (): Promise<LocalAiStatus> => {
    if (disposed) {
      return client.getStatus();
    }
    return client.enableLocalAI();
  };

  const clearCache = async (): Promise<ClearModelCacheResult> => {
    if (disposed) {
      return { supported: false, cleared: false, deletedBuckets: [] };
    }
    isClearing = true;
    render(client.getStatus());
    try {
      const result = await client.disableAndClearCache();
      if (!disposed) {
        options.onCacheCleared?.(result);
      }
      return result;
    } finally {
      isClearing = false;
      if (!disposed) {
        render(client.getStatus());
      }
    }
  };

  const onEnableClick = (): void => {
    void enable();
  };
  const onClearClick = (): void => {
    void clearCache();
  };

  enableBtn.addEventListener('click', onEnableClick);
  clearBtn.addEventListener('click', onClearClick);

  const unsubscribe = client.subscribe((nextStatus) => {
    if (disposed) {
      return;
    }
    render(nextStatus);
    options.onStatusChange?.(nextStatus);
  });

  // Render initial state without calling enableLocalAI() on mount.
  render(client.getStatus());

  return {
    root,
    getStatus: () => client.getStatus(),
    enable,
    clearCache,
    dispose: () => {
      if (disposed) {
        return;
      }
      disposed = true;
      unsubscribe();
      enableBtn.removeEventListener('click', onEnableClick);
      clearBtn.removeEventListener('click', onClearClick);
      root.remove();
    },
  };
}
