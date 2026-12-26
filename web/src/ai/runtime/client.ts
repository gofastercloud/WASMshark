import {
  classifySessionHeuristic,
  type SessionInsight,
  type SessionSummary,
} from '../classifier/index.ts';
import {
  clearModelCache,
  getModelCacheStatus,
  type CacheStorageLike,
  type ClearModelCacheResult,
  type ModelCacheStatus,
} from './cache.ts';
import {
  createInitialLocalAiStatus,
  DEFAULT_INFER_TIMEOUT_MS,
  formatLocalAiError,
  type CaptureSummary,
  type LocalAiAskResult,
  type LocalAiDiagnostic,
  type LocalAiStatus,
  type LocalAiWorkerRequest,
  type LocalAiWorkerResponse,
} from './protocol.ts';
import {
  buildDeterministicAskAnswer,
  sanitizeCaptureSummary,
  shouldPreferWasmBackend,
  type NavigatorGpuLike,
} from './worker.ts';

/** Minimal Web Worker contract required by {@link LocalAiClient}. */
export interface LocalAiWorkerLike {
  onmessage: ((event: MessageEvent<LocalAiWorkerResponse>) => void) | null;
  onerror: ((event: ErrorEvent) => void) | null;
  postMessage(message: LocalAiWorkerRequest): void;
  terminate(): void;
}

/** Configuration options for {@link LocalAiClient}. */
export interface LocalAiClientOptions {
  readonly workerFactory?: () => LocalAiWorkerLike;
  readonly inferTimeoutMs?: number;
  readonly cacheStorage?: CacheStorageLike | null;
  readonly getNavigator?: () => NavigatorGpuLike | undefined;
}

/** Listener notified whenever the local AI runtime status changes. */
export type LocalAiStatusListener = (status: LocalAiStatus) => void;

interface PendingInfer {
  readonly summary: SessionSummary;
  readonly startedAt: number;
  readonly resolve: (insight: SessionInsight) => void;
  readonly timerId: ReturnType<typeof setTimeout>;
}

interface PendingAsk {
  readonly question: string;
  readonly summary: SessionSummary;
  readonly captureSummary?: CaptureSummary;
  readonly startedAt: number;
  readonly resolve: (result: LocalAiAskResult) => void;
  readonly timerId: ReturnType<typeof setTimeout>;
}

function defaultWorkerFactory(): LocalAiWorkerLike {
  return new Worker(new URL('./worker.ts', import.meta.url), {
    type: 'module',
  }) as unknown as LocalAiWorkerLike;
}

/**
 * Main-thread controller for opt-in local micro-LLM inference.
 * Enforces strict opt-in: zero workers, network requests, or weight downloads
 * occur until {@link enableLocalAI} is explicitly called.
 */
export class LocalAiClient {
  private readonly workerFactory: () => LocalAiWorkerLike;
  private readonly inferTimeoutMs: number;
  private readonly cacheStorage: CacheStorageLike | null | undefined;
  private readonly getNavigator: () => NavigatorGpuLike | undefined;
  private readonly listeners = new Set<LocalAiStatusListener>();
  private readonly pendingInfers = new Map<string, PendingInfer>();
  private readonly pendingAsks = new Map<string, PendingAsk>();

  private status: LocalAiStatus = createInitialLocalAiStatus();
  private worker: LocalAiWorkerLike | null = null;
  private nextRequestSeq = 0;
  private enablePromise: Promise<LocalAiStatus> | null = null;
  private pendingInitResolve: ((status: LocalAiStatus) => void) | null = null;
  private webgpuFallbackAttempted = false;
  private pendingFallbackDiagnostic: LocalAiDiagnostic | null = null;

  constructor(options: LocalAiClientOptions = {}) {
    this.workerFactory = options.workerFactory ?? defaultWorkerFactory;
    this.inferTimeoutMs = options.inferTimeoutMs ?? DEFAULT_INFER_TIMEOUT_MS;
    this.cacheStorage = options.cacheStorage;
    this.getNavigator =
      options.getNavigator ??
      (() => (globalThis as { navigator?: NavigatorGpuLike }).navigator);
  }

  /** Returns the current immutable runtime status snapshot. */
  getStatus(): LocalAiStatus {
    return this.status;
  }

  /** Subscribes to status and download progress updates. Returns an unsubscribe function. */
  subscribe(listener: LocalAiStatusListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  /**
   * Explicitly opts in to downloading and initializing the local micro-LLM
   * inside a dedicated Web Worker.
   */
  async enableLocalAI(): Promise<LocalAiStatus> {
    if (this.status.state === 'ready' || this.status.state === 'inferring') {
      return this.status;
    }
    if (this.enablePromise) {
      return this.enablePromise;
    }

    if (
      this.workerFactory === defaultWorkerFactory &&
      typeof Worker === 'undefined'
    ) {
      this.updateStatus({
        state: 'unsupported',
        backend: null,
        progress: null,
        error: 'Web Workers are not supported in this environment.',
        diagnostic: null,
      });
      return this.status;
    }

    this.enablePromise = new Promise<LocalAiStatus>((resolve) => {
      this.pendingInitResolve = resolve;
      this.webgpuFallbackAttempted = false;
      this.pendingFallbackDiagnostic = null;
      const worker = this.ensureWorker();
      this.updateStatus({
        state: 'downloading',
        backend: null,
        progress: null,
        error: null,
        diagnostic: null,
      });

      const requestId = this.allocateRequestId('init');
      const preferWasm = shouldPreferWasmBackend(this.getNavigator());
      worker.postMessage({
        type: 'init',
        requestId,
        ...(preferWasm ? { preferredBackend: 'wasm' as const } : {}),
      });
    }).finally(() => {
      this.enablePromise = null;
      this.pendingInitResolve = null;
      this.pendingFallbackDiagnostic = null;
    });

    return this.enablePromise;
  }

  /**
   * Explains a privacy-sanitized {@link SessionSummary}.
   * Uses the deterministic heuristic immediately when local AI is not ready,
   * or dispatches off-main-thread inference to the Web Worker when ready.
   */
  async explainSession(summary: SessionSummary): Promise<SessionInsight> {
    if (
      !this.worker ||
      (this.status.state !== 'ready' && this.status.state !== 'inferring')
    ) {
      return classifySessionHeuristic(summary);
    }

    const requestId = this.allocateRequestId('infer');
    const worker = this.worker;
    const startedAt = Date.now();

    return new Promise<SessionInsight>((resolve) => {
      const timerId = setTimeout(() => {
        this.pendingInfers.delete(requestId);
        this.restoreReadyIfIdle();
        const durationMs = Math.max(0, Date.now() - startedAt);
        resolve({
          ...classifySessionHeuristic(summary),
          durationMs,
          fallbackReason: `Local AI inference timed out after ${this.inferTimeoutMs}ms.`,
        });
      }, this.inferTimeoutMs + 2_000);

      this.pendingInfers.set(requestId, {
        summary,
        startedAt,
        resolve,
        timerId,
      });
      this.updateStatus({ state: 'inferring' });

      worker.postMessage({
        type: 'infer',
        requestId,
        summary,
        timeoutMs: this.inferTimeoutMs,
      });
    });
  }

  /**
   * Answers an interactive security analyst question about a {@link SessionSummary}
   * (and optional allowlist-only {@link CaptureSummary}).
   * Returns a clearly labelled deterministic grounded answer immediately when local AI
   * is not ready, or dispatches `'ask'` to the Web Worker with timeout fallback.
   */
  async askSession(
    question: string,
    summary: SessionSummary,
    captureSummary?: CaptureSummary,
  ): Promise<LocalAiAskResult> {
    const safeCapture = sanitizeCaptureSummary(captureSummary);
    if (
      !this.worker ||
      (this.status.state !== 'ready' && this.status.state !== 'inferring')
    ) {
      return {
        answer: buildDeterministicAskAnswer(question, summary, safeCapture),
        source: 'heuristic',
        durationMs: 0,
        fallbackUsed: true,
        error: `Deterministic grounded answer (local AI is ${this.status.state}).`,
      };
    }

    const requestId = this.allocateRequestId('ask');
    const worker = this.worker;
    const startedAt = Date.now();

    return new Promise<LocalAiAskResult>((resolve) => {
      const timerId = setTimeout(() => {
        this.pendingAsks.delete(requestId);
        this.restoreReadyIfIdle();
        resolve({
          answer: buildDeterministicAskAnswer(question, summary, safeCapture),
          source: 'heuristic',
          durationMs: Math.max(0, Date.now() - startedAt),
          fallbackUsed: true,
          error: `Local AI Q&A timed out after ${this.inferTimeoutMs}ms.`,
        });
      }, this.inferTimeoutMs + 2_000);

      this.pendingAsks.set(requestId, {
        question,
        summary,
        captureSummary: safeCapture,
        startedAt,
        resolve,
        timerId,
      });
      this.updateStatus({ state: 'inferring' });

      worker.postMessage({
        type: 'ask',
        requestId,
        question,
        summary,
        ...(safeCapture ? { captureSummary: safeCapture } : {}),
        timeoutMs: this.inferTimeoutMs,
      });
    });
  }

  /**
   * Disables local AI, terminates the dedicated worker, resets state to `idle`,
   * and deletes cached model weights from browser Cache Storage.
   */
  async disableAndClearCache(): Promise<ClearModelCacheResult> {
    this.teardownWorker();
    this.updateStatus(createInitialLocalAiStatus());
    return clearModelCache(this.cacheStorage);
  }

  /** Inspects browser Cache Storage for locally cached model weights. */
  async getCacheStatus(): Promise<ModelCacheStatus> {
    return getModelCacheStatus(this.cacheStorage);
  }

  private allocateRequestId(prefix: string): string {
    this.nextRequestSeq += 1;
    return `${prefix}-${this.nextRequestSeq}`;
  }

  private updateStatus(patch: Partial<LocalAiStatus>): void {
    this.status = {
      ...this.status,
      ...patch,
    };
    for (const listener of this.listeners) {
      listener(this.status);
    }
  }

  private ensureWorker(): LocalAiWorkerLike {
    if (this.worker) {
      return this.worker;
    }
    const worker = this.workerFactory();
    worker.onmessage = (event) => this.handleWorkerMessage(event.data);
    worker.onerror = (event) => {
      const formatted = formatLocalAiError(
        event?.message || 'Local AI Web Worker crashed.',
      );
      this.teardownWorker(false);
      this.updateStatus({
        state: 'error',
        backend: null,
        progress: null,
        error: formatted.message,
        diagnostic: formatted.diagnostic,
      });
      this.pendingInitResolve?.(this.status);
      this.pendingInitResolve = null;
    };
    this.worker = worker;
    return worker;
  }

  private handleWorkerMessage(msg: LocalAiWorkerResponse): void {
    switch (msg.type) {
      case 'state': {
        this.updateStatus({
          state: msg.state,
          ...(msg.backend !== undefined ? { backend: msg.backend } : {}),
          ...(msg.error !== undefined ? { error: msg.error } : {}),
          ...(msg.diagnostic !== undefined
            ? {
                diagnostic:
                  msg.diagnostic ?? this.pendingFallbackDiagnostic ?? null,
              }
            : {}),
        });
        break;
      }
      case 'progress': {
        this.updateStatus({ progress: msg.progress });
        break;
      }
      case 'init_result': {
        if (msg.ok) {
          const diagnostic =
            msg.diagnostic ?? this.pendingFallbackDiagnostic ?? null;
          this.pendingFallbackDiagnostic = null;
          this.updateStatus({
            state: 'ready',
            backend: msg.backend,
            progress: null,
            error: null,
            diagnostic,
          });
          this.pendingInitResolve?.(this.status);
          this.pendingInitResolve = null;
        } else if (msg.fallbackToWasm && !this.webgpuFallbackAttempted) {
          this.webgpuFallbackAttempted = true;
          const fallbackDiagnostic: LocalAiDiagnostic = msg.diagnostic ?? {
            code: 'webgpu-init-failed-fallback-wasm',
            severity: 'warning',
            message:
              'WebGPU initialization failed; falling back to WebAssembly (WASM) backend.',
            detail: msg.error,
          };
          this.pendingFallbackDiagnostic = fallbackDiagnostic;
          this.teardownWorker(false);
          this.updateStatus({
            state: 'downloading',
            backend: null,
            progress: null,
            error: null,
            diagnostic: fallbackDiagnostic,
          });
          const freshWorker = this.ensureWorker();
          const requestId = this.allocateRequestId('init');
          freshWorker.postMessage({
            type: 'init',
            requestId,
            preferredBackend: 'wasm',
          });
        } else {
          this.pendingFallbackDiagnostic = null;
          this.teardownWorker(false);
          this.updateStatus({
            state: msg.unsupported ? 'unsupported' : 'error',
            backend: null,
            progress: null,
            error: msg.error,
            diagnostic: msg.diagnostic ?? null,
          });
          this.pendingInitResolve?.(this.status);
          this.pendingInitResolve = null;
        }
        break;
      }
      case 'infer_result': {
        const pending = this.pendingInfers.get(msg.requestId);
        if (pending) {
          clearTimeout(pending.timerId);
          this.pendingInfers.delete(msg.requestId);
          this.restoreReadyIfIdle();
          const durationMs =
            msg.durationMs ??
            msg.insight.durationMs ??
            Math.max(0, Date.now() - pending.startedAt);
          const fallbackReason =
            msg.insight.fallbackReason ??
            (msg.fallbackUsed
              ? (msg.error ?? 'Fell back to deterministic heuristic.')
              : undefined);
          pending.resolve({
            ...msg.insight,
            durationMs,
            ...(fallbackReason !== undefined ? { fallbackReason } : {}),
          });
        }
        break;
      }
      case 'ask_result': {
        const pending = this.pendingAsks.get(msg.requestId);
        if (pending) {
          clearTimeout(pending.timerId);
          this.pendingAsks.delete(msg.requestId);
          this.restoreReadyIfIdle();
          pending.resolve(msg.result);
        }
        break;
      }
      case 'dispose_result':
        break;
    }
  }

  private restoreReadyIfIdle(): void {
    if (
      this.pendingInfers.size === 0 &&
      this.pendingAsks.size === 0 &&
      this.status.state === 'inferring'
    ) {
      this.updateStatus({ state: 'ready' });
    }
  }

  private teardownWorker(resolvePendingInit = true): void {
    for (const [, pending] of this.pendingInfers) {
      clearTimeout(pending.timerId);
      pending.resolve({
        ...classifySessionHeuristic(pending.summary),
        durationMs: Math.max(0, Date.now() - pending.startedAt),
        fallbackReason: 'Local AI worker terminated during inference.',
      });
    }
    this.pendingInfers.clear();

    for (const [, pending] of this.pendingAsks) {
      clearTimeout(pending.timerId);
      pending.resolve({
        answer: buildDeterministicAskAnswer(
          pending.question,
          pending.summary,
          pending.captureSummary,
        ),
        source: 'heuristic',
        durationMs: Math.max(0, Date.now() - pending.startedAt),
        fallbackUsed: true,
        error: 'Local AI worker terminated during Q&A.',
      });
    }
    this.pendingAsks.clear();

    if (this.worker) {
      this.worker.onmessage = null;
      this.worker.onerror = null;
      this.worker.terminate();
      this.worker = null;
    }

    if (resolvePendingInit && this.pendingInitResolve) {
      const resolve = this.pendingInitResolve;
      this.pendingInitResolve = null;
      this.updateStatus(createInitialLocalAiStatus());
      resolve(this.status);
    }
  }
}
