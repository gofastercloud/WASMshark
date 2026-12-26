import { parseFilter } from '../../filter/index.ts';
import {
  classifySessionHeuristic,
  SESSION_CATEGORIES,
  type FilterChipSpec,
  type InsightSource,
  type SessionCategory,
  type SessionInsight,
  type SessionSummary,
} from '../classifier/index.ts';
import {
  DEFAULT_INFER_TIMEOUT_MS,
  LOCAL_AI_MODEL_MANIFEST,
  type DownloadProgress,
  type LocalAiBackend,
  type LocalAiWorkerRequest,
  type LocalAiWorkerResponse,
} from './protocol.ts';

/** Minimal chat message shape accepted by `@huggingface/transformers` v3 text-generation pipelines. */
export interface ChatMessage {
  readonly role: 'system' | 'user' | 'assistant';
  readonly content: string;
}

/** Minimal pipeline function signature used by the local AI worker. */
export type TextGenerationRunner = ((
  input: string | ChatMessage[],
  options?: {
    max_new_tokens?: number;
    do_sample?: boolean;
    temperature?: number;
    return_full_text?: boolean;
  },
) => Promise<unknown>) & {
  dispose?: () => Promise<void> | void;
};

/** Subset of `@huggingface/transformers` v3 used by the worker. */
export interface TransformersModuleLike {
  readonly env?: {
    allowLocalModels?: boolean;
    allowRemoteModels?: boolean;
    useBrowserCache?: boolean;
  };
  readonly pipeline: (
    task: 'text-generation',
    model: string,
    options?: {
      device?: LocalAiBackend;
      dtype?: string;
      progress_callback?: (info: Record<string, unknown>) => void;
    },
  ) => Promise<TextGenerationRunner>;
}

/** Minimal navigator surface used for WebGPU adapter detection. */
export interface NavigatorGpuLike {
  readonly gpu?: {
    readonly requestAdapter?: () => Promise<unknown | null>;
  };
}

/** Injectable dependencies for testing the Web Worker runtime without a real browser Worker. */
export interface WorkerRuntimeDeps {
  readonly loadTransformers?: () => Promise<TransformersModuleLike>;
  readonly getNavigator?: () => NavigatorGpuLike | undefined;
  readonly isWasmSupported?: () => boolean;
}

const CATEGORY_SET: ReadonlySet<string> = new Set(SESSION_CATEGORIES);
const MAX_EXPLANATION_LENGTH = 500;

const SYSTEM_PROMPT = [
  'You are a network security session analyst.',
  'Given a privacy-sanitized SessionSummary JSON object, reply with ONLY a single valid JSON object (no markdown, no prose) with keys:',
  `"category": one of ${JSON.stringify(SESSION_CATEGORIES)},`,
  '"explanation": 1-2 concise sentences explaining the session posture or anomaly,',
  '"filterChip": { "label": short string, "filterExpr": display filter expression },',
  '"confidence": number between 0 and 1.',
].join(' ');

/** Builds the compact chat prompt from an allowlist-only {@link SessionSummary}. */
export function buildSessionPromptMessages(
  summary: SessionSummary,
): ChatMessage[] {
  return [
    { role: 'system', content: SYSTEM_PROMPT },
    { role: 'user', content: JSON.stringify(summary) },
  ];
}

function normalizeProgress(raw: Record<string, unknown>): DownloadProgress {
  const status = typeof raw.status === 'string' ? raw.status : 'progress';
  const file = typeof raw.file === 'string' ? raw.file : undefined;
  const progress =
    typeof raw.progress === 'number' && Number.isFinite(raw.progress)
      ? raw.progress
      : undefined;
  const loaded =
    typeof raw.loaded === 'number' && Number.isFinite(raw.loaded)
      ? raw.loaded
      : undefined;
  const total =
    typeof raw.total === 'number' && Number.isFinite(raw.total)
      ? raw.total
      : undefined;

  return {
    status,
    ...(file !== undefined ? { file } : {}),
    ...(progress !== undefined ? { progress } : {}),
    ...(loaded !== undefined ? { loaded } : {}),
    ...(total !== undefined ? { total } : {}),
  };
}

function extractGeneratedText(output: unknown): string | null {
  const first = Array.isArray(output) ? output[0] : output;
  if (typeof first === 'string') {
    return first;
  }
  if (!first || typeof first !== 'object') {
    return null;
  }

  const generated = (first as { generated_text?: unknown }).generated_text;
  if (typeof generated === 'string') {
    return generated;
  }
  if (Array.isArray(generated)) {
    for (let i = generated.length - 1; i >= 0; i--) {
      const msg = generated[i] as { role?: unknown; content?: unknown } | null;
      if (msg && typeof msg.content === 'string') {
        if (!msg.role || msg.role === 'assistant') {
          return msg.content;
        }
      }
    }
  }
  return null;
}

function extractJsonObject(text: string): Record<string, unknown> | null {
  const trimmed = text.trim();
  if (!trimmed) {
    return null;
  }

  const start = trimmed.indexOf('{');
  const end = trimmed.lastIndexOf('}');
  if (start === -1 || end <= start) {
    return null;
  }

  try {
    const parsed: unknown = JSON.parse(trimmed.slice(start, end + 1));
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    return null;
  }
  return null;
}

function parseFilterChip(
  raw: unknown,
  fallbackChip: FilterChipSpec,
): FilterChipSpec {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return fallbackChip;
  }
  const obj = raw as {
    label?: unknown;
    filterExpr?: unknown;
    description?: unknown;
  };
  if (
    typeof obj.label !== 'string' ||
    obj.label.trim().length === 0 ||
    typeof obj.filterExpr !== 'string' ||
    obj.filterExpr.trim().length === 0
  ) {
    return fallbackChip;
  }

  const filterExpr = obj.filterExpr.trim();
  const parsedFilter = parseFilter(filterExpr);
  if (!parsedFilter.ast || parsedFilter.diagnostics.length > 0) {
    return fallbackChip;
  }

  return {
    label: obj.label.trim().slice(0, 48),
    filterExpr,
    ...(typeof obj.description === 'string' && obj.description.trim().length > 0
      ? { description: obj.description.trim().slice(0, 120) }
      : {}),
  };
}

/**
 * Parses raw LLM text generation output into a validated {@link SessionInsight},
 * returning `null` if required fields are missing or malformed.
 */
export function parseModelInsightResponse(
  rawOutput: unknown,
  summary: SessionSummary,
  backend: LocalAiBackend,
): SessionInsight | null {
  const text = extractGeneratedText(rawOutput);
  if (!text) {
    return null;
  }

  const parsed = extractJsonObject(text);
  if (!parsed) {
    return null;
  }

  const category = parsed.category;
  if (typeof category !== 'string' || !CATEGORY_SET.has(category)) {
    return null;
  }

  const explanation =
    typeof parsed.explanation === 'string' ? parsed.explanation.trim() : '';
  if (!explanation) {
    return null;
  }

  const heuristic = classifySessionHeuristic(summary);
  const filterChip = parseFilterChip(parsed.filterChip, heuristic.filterChip);
  const source: InsightSource =
    backend === 'webgpu' ? 'local-llm-webgpu' : 'local-llm-wasm';

  const rawConfidence = parsed.confidence;
  const confidence =
    typeof rawConfidence === 'number' &&
    Number.isFinite(rawConfidence) &&
    rawConfidence >= 0 &&
    rawConfidence <= 1
      ? rawConfidence
      : 0.85;

  return {
    category: category as SessionCategory,
    explanation: explanation.slice(0, MAX_EXPLANATION_LENGTH),
    source,
    filterChip,
    confidence,
  };
}

/** Detects whether WebGPU is usable in the current execution environment. */
export async function detectWebGpuSupport(
  nav: NavigatorGpuLike | undefined = (
    globalThis as { navigator?: NavigatorGpuLike }
  ).navigator,
): Promise<boolean> {
  if (!nav?.gpu || typeof nav.gpu.requestAdapter !== 'function') {
    return false;
  }
  try {
    const adapter = await nav.gpu.requestAdapter();
    return Boolean(adapter);
  } catch {
    return false;
  }
}

async function defaultLoadTransformers(): Promise<TransformersModuleLike> {
  const mod = await import('@huggingface/transformers');
  return mod as unknown as TransformersModuleLike;
}

function defaultIsWasmSupported(): boolean {
  return typeof WebAssembly === 'object' && typeof WebAssembly.instantiate === 'function';
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  let timerId: ReturnType<typeof setTimeout> | undefined;
  const timeoutPromise = new Promise<never>((_, reject) => {
    timerId = setTimeout(() => {
      reject(new Error(`Local AI inference timed out after ${timeoutMs}ms`));
    }, timeoutMs);
  });

  return Promise.race([promise, timeoutPromise]).finally(() => {
    if (timerId !== undefined) {
      clearTimeout(timerId);
    }
  });
}

/**
 * Creates the message handler for the dedicated local AI Web Worker.
 * Model weights are only loaded when an explicit `'init'` request is received.
 */
export function createLocalAiWorkerHandler(
  postResponse: (response: LocalAiWorkerResponse) => void,
  deps: WorkerRuntimeDeps = {},
): (event: Pick<MessageEvent<LocalAiWorkerRequest>, 'data'>) => Promise<void> {
  const loadTransformers = deps.loadTransformers ?? defaultLoadTransformers;
  const getNavigator =
    deps.getNavigator ??
    (() => (globalThis as { navigator?: NavigatorGpuLike }).navigator);
  const isWasmSupported = deps.isWasmSupported ?? defaultIsWasmSupported;

  let generator: TextGenerationRunner | null = null;
  let activeBackend: LocalAiBackend | null = null;
  let initPromise: Promise<LocalAiBackend> | null = null;

  async function initializePipeline(): Promise<LocalAiBackend> {
    if (generator && activeBackend) {
      return activeBackend;
    }
    if (initPromise) {
      return initPromise;
    }

    initPromise = (async () => {
      const hasWebGpu = await detectWebGpuSupport(getNavigator());
      const hasWasm = isWasmSupported();

      if (!hasWebGpu && !hasWasm) {
        const err = new Error('Neither WebGPU nor WebAssembly is supported in this browser.');
        (err as Error & { unsupported?: boolean }).unsupported = true;
        throw err;
      }

      postResponse({ type: 'state', state: 'downloading', backend: null });

      const transformers = await loadTransformers();
      if (transformers.env) {
        transformers.env.allowLocalModels = false;
        transformers.env.allowRemoteModels = true;
        transformers.env.useBrowserCache = true;
      }

      const progressCallback = (info: Record<string, unknown>) => {
        postResponse({ type: 'progress', progress: normalizeProgress(info) });
      };

      if (hasWebGpu) {
        try {
          generator = await transformers.pipeline(
            LOCAL_AI_MODEL_MANIFEST.task,
            LOCAL_AI_MODEL_MANIFEST.modelId,
            {
              device: 'webgpu',
              dtype: LOCAL_AI_MODEL_MANIFEST.webgpuDtype,
              progress_callback: progressCallback,
            },
          );
          activeBackend = 'webgpu';
          return 'webgpu';
        } catch (webgpuErr) {
          if (!hasWasm) {
            throw webgpuErr;
          }
          // Fall back automatically to WASM when WebGPU initialization fails.
        }
      }

      generator = await transformers.pipeline(
        LOCAL_AI_MODEL_MANIFEST.task,
        LOCAL_AI_MODEL_MANIFEST.modelId,
        {
          device: 'wasm',
          dtype: LOCAL_AI_MODEL_MANIFEST.wasmDtype,
          progress_callback: progressCallback,
        },
      );
      activeBackend = 'wasm';
      return 'wasm';
    })().catch((err) => {
      initPromise = null;
      generator = null;
      activeBackend = null;
      throw err;
    });

    return initPromise;
  }

  async function handleInit(requestId: string): Promise<void> {
    try {
      const backend = await initializePipeline();
      postResponse({ type: 'state', state: 'ready', backend, error: null });
      postResponse({ type: 'init_result', requestId, ok: true, backend });
    } catch (err) {
      const unsupported = Boolean(
        (err as { unsupported?: boolean } | null)?.unsupported,
      );
      const message = err instanceof Error ? err.message : String(err);
      postResponse({
        type: 'state',
        state: unsupported ? 'unsupported' : 'error',
        backend: null,
        error: message,
      });
      postResponse({
        type: 'init_result',
        requestId,
        ok: false,
        unsupported,
        error: message,
      });
    }
  }

  async function handleInfer(
    requestId: string,
    summary: SessionSummary,
    timeoutMs: number = DEFAULT_INFER_TIMEOUT_MS,
  ): Promise<void> {
    if (!generator || !activeBackend) {
      postResponse({
        type: 'infer_result',
        requestId,
        insight: classifySessionHeuristic(summary),
        fallbackUsed: true,
        error: 'Local AI model is not initialized.',
      });
      return;
    }

    const backend = activeBackend;
    postResponse({ type: 'state', state: 'inferring', backend, error: null });

    try {
      const messages = buildSessionPromptMessages(summary);
      const output = await withTimeout(
        generator(messages, {
          max_new_tokens: 180,
          do_sample: false,
          temperature: 0,
          return_full_text: false,
        }),
        timeoutMs,
      );

      const insight = parseModelInsightResponse(output, summary, backend);
      if (insight) {
        postResponse({ type: 'state', state: 'ready', backend, error: null });
        postResponse({
          type: 'infer_result',
          requestId,
          insight,
          fallbackUsed: false,
        });
        return;
      }

      postResponse({ type: 'state', state: 'ready', backend, error: null });
      postResponse({
        type: 'infer_result',
        requestId,
        insight: classifySessionHeuristic(summary),
        fallbackUsed: true,
        error: 'Malformed model output; fell back to deterministic heuristic.',
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      postResponse({ type: 'state', state: 'ready', backend, error: null });
      postResponse({
        type: 'infer_result',
        requestId,
        insight: classifySessionHeuristic(summary),
        fallbackUsed: true,
        error: message,
      });
    }
  }

  async function handleDispose(requestId?: string): Promise<void> {
    const current = generator;
    generator = null;
    activeBackend = null;
    initPromise = null;
    if (current && typeof current.dispose === 'function') {
      try {
        await current.dispose();
      } catch {
        // Ignore disposal errors during teardown.
      }
    }
    postResponse({ type: 'state', state: 'idle', backend: null, error: null });
    postResponse({ type: 'dispose_result', ...(requestId ? { requestId } : {}) });
  }

  return async (event) => {
    const req = event.data;
    switch (req.type) {
      case 'init':
        await handleInit(req.requestId);
        break;
      case 'infer':
        await handleInfer(req.requestId, req.summary, req.timeoutMs);
        break;
      case 'dispose':
        await handleDispose(req.requestId);
        break;
    }
  };
}

interface WorkerScopeLike {
  onmessage: ((event: MessageEvent<LocalAiWorkerRequest>) => void) | null;
  postMessage(message: LocalAiWorkerResponse): void;
}

const maybeWorkerScope = globalThis as unknown as Partial<WorkerScopeLike> & {
  WorkerGlobalScope?: unknown;
};

if (
  typeof maybeWorkerScope.WorkerGlobalScope !== 'undefined' &&
  typeof maybeWorkerScope.postMessage === 'function'
) {
  maybeWorkerScope.onmessage = createLocalAiWorkerHandler((msg) =>
    maybeWorkerScope.postMessage!(msg),
  );
}
