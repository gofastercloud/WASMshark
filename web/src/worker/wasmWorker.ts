import type { WorkerRequest, WorkerResponse } from './types.ts';
import {
  dissectCaptureWithAbi,
  parseCaptureWithAbi,
  serializeError,
  validateWasmExports,
  WasmAbiError,
  type WasmAbiExports,
} from './wasmAbi.ts';

export const WASM_BINARY_PATH = '/wasm/wasmshark.wasm';

/**
 * Instantiates the same-origin WASMshark module via `instantiateStreaming`
 * with an `ArrayBuffer` fallback when streaming is unavailable.
 */
export async function loadWasmAbi(
  wasmUrl: string = WASM_BINARY_PATH,
  fetchFn: typeof fetch = fetch,
): Promise<WasmAbiExports> {
  const response = await fetchFn(wasmUrl);
  if (!response.ok) {
    throw new WasmAbiError(
      'MODULE_UNAVAILABLE',
      `Failed to fetch WASM module (${response.status} ${response.statusText})`,
    );
  }

  let instantiated: WebAssembly.WebAssemblyInstantiatedSource;
  if (typeof WebAssembly.instantiateStreaming === 'function') {
    const fallbackResponse =
      typeof response.clone === 'function' ? response.clone() : null;
    try {
      instantiated = await WebAssembly.instantiateStreaming(response, {});
    } catch {
      if (!fallbackResponse) {
        throw new WasmAbiError(
          'MODULE_UNAVAILABLE',
          'Streaming WASM instantiation failed without fallback body',
        );
      }
      const bytes = await fallbackResponse.arrayBuffer();
      instantiated = await WebAssembly.instantiate(bytes, {});
    }
  } else {
    const bytes = await response.arrayBuffer();
    instantiated = await WebAssembly.instantiate(bytes, {});
  }

  return validateWasmExports(instantiated.instance.exports);
}

interface WorkerScopeLike {
  onmessage: ((event: MessageEvent<WorkerRequest>) => void) | null;
  postMessage(message: WorkerResponse): void;
}

/** Creates the message handler used by the dedicated WASM Web Worker. */
export function createWorkerMessageHandler(
  getAbi: () => Promise<WasmAbiExports>,
  postResponse: (response: WorkerResponse) => void,
): (event: Pick<MessageEvent<WorkerRequest>, 'data'>) => Promise<void> {
  return async (event) => {
    const req = event.data;
    try {
      const abi = await getAbi();
      if (req.type === 'dissect') {
        const result = dissectCaptureWithAbi(abi, new Uint8Array(req.buffer));
        postResponse({ id: req.id, type: 'dissect', ok: true, result });
        return;
      }
      const result = parseCaptureWithAbi(abi, new Uint8Array(req.buffer));
      postResponse({ id: req.id, type: 'parse', ok: true, result });
    } catch (err) {
      postResponse({
        id: req.id,
        ok: false,
        error: serializeError(err),
      });
    }
  };
}

const maybeWorkerScope = globalThis as unknown as Partial<WorkerScopeLike> & {
  WorkerGlobalScope?: unknown;
};

if (
  typeof maybeWorkerScope.WorkerGlobalScope !== 'undefined' &&
  typeof maybeWorkerScope.postMessage === 'function'
) {
  let abiPromise: Promise<WasmAbiExports> | null = null;
  const getAbi = (): Promise<WasmAbiExports> => {
    if (!abiPromise) {
      abiPromise = loadWasmAbi().catch((err) => {
        abiPromise = null;
        throw err;
      });
    }
    return abiPromise;
  };
  maybeWorkerScope.onmessage = createWorkerMessageHandler(getAbi, (msg) =>
    maybeWorkerScope.postMessage!(msg),
  );
}
