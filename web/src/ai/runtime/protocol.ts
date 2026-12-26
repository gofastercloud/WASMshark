import type { SessionInsight, SessionSummary } from '../classifier/index.ts';

/** Hugging Face model identifier for the local opt-in micro-LLM. */
export const LOCAL_AI_MODEL_ID = 'onnx-community/SmolLM2-360M-Instruct';

/** Default inference timeout in milliseconds before falling back to heuristics. */
export const DEFAULT_INFER_TIMEOUT_MS = 15_000;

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
  readonly wasmDtype: 'q4';
  readonly approxMinSizeMb: number;
  readonly approxMaxSizeMb: number;
  readonly approxSizeLabel: string;
  readonly description: string;
}

/** Static manifest for the opt-in local micro-LLM runtime. */
export const LOCAL_AI_MODEL_MANIFEST: ModelManifest = {
  modelId: LOCAL_AI_MODEL_ID,
  displayName: 'SmolLM2-360M-Instruct',
  task: 'text-generation',
  webgpuDtype: 'q4f16',
  wasmDtype: 'q4',
  approxMinSizeMb: 200,
  approxMaxSizeMb: 350,
  approxSizeLabel: '~200-350 MB',
  description:
    'Optional on-device 360M parameter model cached locally in browser Cache Storage. No packet data leaves your device.',
};

/** Download and initialization progress reported by the model loader. */
export interface DownloadProgress {
  readonly status: string;
  readonly file?: string;
  readonly progress?: number;
  readonly loaded?: number;
  readonly total?: number;
}

/** Observable status snapshot exposed by {@link LocalAiClient}. */
export interface LocalAiStatus {
  readonly state: LocalAiState;
  readonly backend: LocalAiBackend | null;
  readonly progress: DownloadProgress | null;
  readonly error: string | null;
  readonly model: ModelManifest;
}

/** Messages sent from the main thread to the local AI Web Worker. */
export type LocalAiWorkerRequest =
  | {
      readonly type: 'init';
      readonly requestId: string;
    }
  | {
      readonly type: 'infer';
      readonly requestId: string;
      readonly summary: SessionSummary;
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
    }
  | {
      readonly type: 'init_result';
      readonly requestId: string;
      readonly ok: false;
      readonly unsupported?: boolean;
      readonly error: string;
    }
  | {
      readonly type: 'infer_result';
      readonly requestId: string;
      readonly insight: SessionInsight;
      readonly fallbackUsed: boolean;
      readonly error?: string;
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
    model: LOCAL_AI_MODEL_MANIFEST,
  };
}
