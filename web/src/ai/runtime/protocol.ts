import type {
  InsightSource,
  SessionInsight,
  SessionSummary,
} from '../classifier/index.ts';

/** Hugging Face model identifier for the local opt-in micro-LLM. */
export const LOCAL_AI_MODEL_ID = 'onnx-community/SmolLM2-135M-Instruct-ONNX';

/** Default inference timeout in milliseconds before falling back to heuristics. */
export const DEFAULT_INFER_TIMEOUT_MS = 30_000;

/** Ordered lifecycle states for the local AI runtime state machine. */
export const LOCAL_AI_STATES = [
  'idle',
  'downloading',
  'ready',
  'inferring',
  'error',
  'unsupported',
] as const;

/** Lifecycle state of the local AI runtime. */
export type LocalAiState = (typeof LOCAL_AI_STATES)[number];

/** Active execution backend selected inside the Web Worker. */
export type LocalAiBackend = 'webgpu' | 'wasm';

/** Transparent metadata describing the opt-in local model download. */
export interface ModelManifest {
  readonly modelId: string;
  readonly displayName: string;
  readonly task: 'text-generation';
  readonly webgpuDtype: 'q4f16';
  readonly wasmDtype: 'q8';
  readonly approxMinSizeMb: number;
  readonly approxMaxSizeMb: number;
  readonly approxSizeLabel: string;
  readonly allowedHosts: readonly string[];
  readonly description: string;
}

/** Static manifest for the opt-in local micro-LLM runtime. */
export const LOCAL_AI_MODEL_MANIFEST: ModelManifest = {
  modelId: LOCAL_AI_MODEL_ID,
  displayName: 'SmolLM2-135M-Instruct',
  task: 'text-generation',
  webgpuDtype: 'q4f16',
  wasmDtype: 'q8',
  approxMinSizeMb: 110,
  approxMaxSizeMb: 135,
  approxSizeLabel: '~112-130 MB',
  allowedHosts: ['huggingface.co', '*.hf.co', 'cas-bridge.xethub.hf.co'],
  description:
    'Optional on-device 135M parameter model cached locally in browser Cache Storage. No packet data leaves your device.',
};

/** Download and initialization progress reported by the model loader. */
export interface DownloadProgress {
  readonly status: string;
  readonly file?: string;
  readonly progress?: number;
  readonly loaded?: number;
  readonly total?: number;
}

/** Structured diagnostic notice surfaced on {@link LocalAiStatus}. */
export type LocalAiDiagnosticCode =
  | 'webgpu-unavailable-fallback-wasm'
  | 'webgpu-init-failed-fallback-wasm'
  | 'onnx-backend-init-failed'
  | 'network-fetch-failed'
  | 'worker-error';

/** Structured diagnostic notice describing runtime fallbacks or network/CSP failures. */
export interface LocalAiDiagnostic {
  readonly code: LocalAiDiagnosticCode;
  readonly severity: 'info' | 'warning' | 'error';
  readonly message: string;
  readonly detail?: string;
}

/** Observable status snapshot exposed by {@link LocalAiClient}. */
export interface LocalAiStatus {
  readonly state: LocalAiState;
  readonly backend: LocalAiBackend | null;
  readonly progress: DownloadProgress | null;
  readonly error: string | null;
  readonly diagnostic: LocalAiDiagnostic | null;
  readonly model: ModelManifest;
}

/**
 * Privacy-preserving, allowlist-only aggregate capture summary safe for
 * interactive local AI Q&A prompts (no raw bytes, payloads, or IP addresses).
 */
export interface CaptureSummary {
  readonly totalPackets: number;
  readonly totalBytes: number;
  readonly sessionCount: number;
  readonly protocolCounts?: Readonly<Record<string, number>>;
  readonly postureCounts?: {
    readonly pqc?: number;
    readonly hybrid?: number;
    readonly classical?: number;
    readonly legacy?: number;
    readonly unknown?: number;
  };
  readonly anomalyCounts?: {
    readonly retransmitSessions?: number;
    readonly resetSessions?: number;
    readonly nxdomainSessions?: number;
  };
  readonly topSni?: readonly string[];
  readonly topAsns?: readonly string[];
}

/** Structured result returned by {@link LocalAiClient.askSession}. */
export interface LocalAiAskResult {
  readonly answer: string;
  readonly source: InsightSource;
  readonly durationMs: number;
  readonly fallbackUsed: boolean;
  readonly error?: string;
}

/** Messages sent from the main thread to the local AI Web Worker. */
export type LocalAiWorkerRequest =
  | {
      readonly type: 'init';
      readonly requestId: string;
      readonly preferredBackend?: LocalAiBackend;
    }
  | {
      readonly type: 'infer';
      readonly requestId: string;
      readonly summary: SessionSummary;
      readonly timeoutMs?: number;
    }
  | {
      readonly type: 'ask';
      readonly requestId: string;
      readonly question: string;
      readonly summary: SessionSummary;
      readonly captureSummary?: CaptureSummary;
      readonly timeoutMs?: number;
    }
  | {
      readonly type: 'dispose';
      readonly requestId?: string;
    };

/** Messages emitted by the local AI Web Worker back to the main thread. */
export type LocalAiWorkerResponse =
  | {
      readonly type: 'state';
      readonly state: LocalAiState;
      readonly backend?: LocalAiBackend | null;
      readonly error?: string | null;
      readonly diagnostic?: LocalAiDiagnostic | null;
    }
  | {
      readonly type: 'progress';
      readonly progress: DownloadProgress;
    }
  | {
      readonly type: 'init_result';
      readonly requestId: string;
      readonly ok: true;
      readonly backend: LocalAiBackend;
      readonly diagnostic?: LocalAiDiagnostic | null;
    }
  | {
      readonly type: 'init_result';
      readonly requestId: string;
      readonly ok: false;
      readonly unsupported?: boolean;
      readonly fallbackToWasm?: boolean;
      readonly error: string;
      readonly diagnostic?: LocalAiDiagnostic | null;
    }
  | {
      readonly type: 'infer_result';
      readonly requestId: string;
      readonly insight: SessionInsight;
      readonly fallbackUsed: boolean;
      readonly durationMs?: number;
      readonly error?: string;
    }
  | {
      readonly type: 'ask_result';
      readonly requestId: string;
      readonly result: LocalAiAskResult;
    }
  | {
      readonly type: 'dispose_result';
      readonly requestId?: string;
    };

/** Creates the initial idle status snapshot for a client instance. */
export function createInitialLocalAiStatus(): LocalAiStatus {
  return {
    state: 'idle',
    backend: null,
    progress: null,
    error: null,
    diagnostic: null,
    model: LOCAL_AI_MODEL_MANIFEST,
  };
}

const ONNX_BACKEND_ERROR_RE =
  /no available backend found|ERR:\s*\[(?:webgpu|wasm)\]|ort-wasm/i;

const WASM_ABORT_OR_OOM_RE =
  /out of memory|\boom\b|bad_alloc|cannot enlarge memory|allocation failed|memory access out of bounds|\bRangeError\b/i;

const NUMERIC_EMSCRIPTEN_PTR_RE = /^\d{5,}$/;

const NETWORK_ERROR_RE =
  /failed to fetch|networkerror|load failed|err_blocked_by_client|content[- ]security[- ]policy|\bcsp\b/i;

/**
 * Translates opaque ONNX Runtime / Emscripten WASM abort / browser fetch / CSP
 * errors into actionable diagnostic messages. ONNX backend init and WASM
 * abort/OOM errors are matched before generic network patterns so
 * `TypeError: Load failed` inside `ERR: [webgpu]`/`ERR: [wasm]` is not
 * misattributed to Hugging Face `connect-src`.
 */
export function formatLocalAiError(err: unknown): {
  readonly message: string;
  readonly diagnostic: LocalAiDiagnostic;
} {
  const rawMessage = err instanceof Error ? err.message : String(err);
  if (
    typeof err === 'number' ||
    err instanceof RangeError ||
    NUMERIC_EMSCRIPTEN_PTR_RE.test(rawMessage.trim()) ||
    WASM_ABORT_OR_OOM_RE.test(rawMessage)
  ) {
    const message = `The browser WebAssembly/GPU runtime ran out of memory or aborted during model initialization (${rawMessage}). Deterministic heuristics remain active.`;
    return {
      message,
      diagnostic: {
        code: 'onnx-backend-init-failed',
        severity: 'error',
        message,
        detail: rawMessage,
      },
    };
  }
  if (ONNX_BACKEND_ERROR_RE.test(rawMessage)) {
    const message = `ONNX Runtime backend initialization failed (${rawMessage}). Ensure same-origin /onnx/ WebAssembly assets are served and WebAssembly is enabled.`;
    return {
      message,
      diagnostic: {
        code: 'onnx-backend-init-failed',
        severity: 'error',
        message:
          'ONNX Runtime WebAssembly/WebGPU backend failed to initialize. Verify same-origin /onnx/ runtime assets and WebAssembly support.',
        detail: rawMessage,
      },
    };
  }
  if (NETWORK_ERROR_RE.test(rawMessage)) {
    const hosts = LOCAL_AI_MODEL_MANIFEST.allowedHosts.join(', ');
    const message = `Model download failed (${rawMessage}). Verify network connectivity and ensure Content-Security-Policy connect-src allows ${hosts}.`;
    return {
      message,
      diagnostic: {
        code: 'network-fetch-failed',
        severity: 'error',
        message: `Model download blocked or unreachable. Check network connectivity and CSP connect-src for: ${hosts}.`,
        detail: rawMessage,
      },
    };
  }
  return {
    message: rawMessage,
    diagnostic: {
      code: 'worker-error',
      severity: 'error',
      message: rawMessage,
    },
  };
}
