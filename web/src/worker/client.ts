import type {
  CaptureIndex,
  DissectedCapture,
  WorkerRequest,
  WorkerResponse,
} from './types.ts';
import { WasmAbiError } from './wasmAbi.ts';

export interface WorkerLike {
  onmessage: ((event: MessageEvent<WorkerResponse>) => void) | null;
  onerror: ((event: ErrorEvent) => void) | null;
  postMessage(message: unknown, transfer?: Transferable[]): void;
  terminate(): void;
}

export interface WasmWorkerClient {
  parseCapture(buffer: ArrayBuffer): Promise<CaptureIndex>;
  dissectCapture(buffer: ArrayBuffer): Promise<DissectedCapture>;
  terminate(): void;
}

interface PendingRequest<T = CaptureIndex | DissectedCapture> {
  resolve(value: T): void;
  reject(reason: Error): void;
}

function defaultWorkerFactory(): WorkerLike {
  return new Worker(new URL('./wasmWorker.ts', import.meta.url), {
    type: 'module',
  }) as unknown as WorkerLike;
}

/**
 * Main-thread Promise RPC client that transfers capture `ArrayBuffer`s
 * off-thread to the dedicated WASM Web Worker with request-ID correlation.
 */
export function createWasmWorkerClient(
  workerFactory: () => WorkerLike = defaultWorkerFactory,
): WasmWorkerClient {
  const worker = workerFactory();
  const pending = new Map<number, PendingRequest>();
  let nextId = 1;
  let terminated = false;

  const rejectAll = (err: Error): void => {
    for (const entry of pending.values()) {
      entry.reject(err);
    }
    pending.clear();
  };

  worker.onmessage = (event) => {
    const msg = event.data;
    const entry = pending.get(msg.id);
    if (!entry) {
      return;
    }
    pending.delete(msg.id);
    if (msg.ok) {
      entry.resolve(msg.result);
    } else {
      entry.reject(
        new WasmAbiError(msg.error.code, msg.error.message, msg.error.status),
      );
    }
  };

  worker.onerror = (event) => {
    const message = event.message || 'Unhandled WASM worker error';
    rejectAll(new WasmAbiError('WORKER_ERROR', message));
  };

  const sendRequest = <T extends CaptureIndex | DissectedCapture>(
    type: 'parse' | 'dissect',
    buffer: ArrayBuffer,
  ): Promise<T> => {
    if (terminated) {
      return Promise.reject(
        new WasmAbiError(
          'WORKER_TERMINATED',
          'WASM worker client has been terminated',
        ),
      );
    }
    const id = nextId;
    nextId += 1;
    return new Promise<T>((resolve, reject) => {
      pending.set(id, {
        resolve: resolve as (value: CaptureIndex | DissectedCapture) => void,
        reject,
      });
      const req: WorkerRequest = { id, type, buffer };
      try {
        worker.postMessage(req, [buffer]);
      } catch (err) {
        pending.delete(id);
        reject(
          err instanceof Error
            ? err
            : new WasmAbiError('WORKER_ERROR', String(err)),
        );
      }
    });
  };

  return {
    parseCapture(buffer: ArrayBuffer): Promise<CaptureIndex> {
      return sendRequest<CaptureIndex>('parse', buffer);
    },
    dissectCapture(buffer: ArrayBuffer): Promise<DissectedCapture> {
      return sendRequest<DissectedCapture>('dissect', buffer);
    },
    terminate(): void {
      if (terminated) {
        return;
      }
      terminated = true;
      rejectAll(
        new WasmAbiError(
          'WORKER_TERMINATED',
          'WASM worker client has been terminated',
        ),
      );
      worker.terminate();
    },
  };
}
