import { vi } from 'vitest';
import {
  createLocalAiWorkerHandler,
  type LocalAiWorkerLike,
  type LocalAiWorkerRequest,
  type LocalAiWorkerResponse,
  type TransformersModuleLike,
} from './index.ts';

export class MockWorker implements LocalAiWorkerLike {
  onmessage: ((event: MessageEvent<LocalAiWorkerResponse>) => void) | null = null;
  onerror: ((event: ErrorEvent) => void) | null = null;
  readonly posted: LocalAiWorkerRequest[] = [];
  terminated = false;

  private readonly handler: (
    event: Pick<MessageEvent<LocalAiWorkerRequest>, 'data'>,
  ) => Promise<void>;

  constructor(
    handler: (
      event: Pick<MessageEvent<LocalAiWorkerRequest>, 'data'>,
    ) => Promise<void>,
  ) {
    this.handler = handler;
  }

  postMessage(message: LocalAiWorkerRequest): void {
    this.posted.push(message);
    void this.handler({ data: message });
  }

  terminate(): void {
    this.terminated = true;
  }
}

export type ReadyWorkerGenerateOpts = {
  max_new_tokens?: number;
  repetition_penalty?: number;
  no_repeat_ngram_size?: number;
};

/** Creates a mock local-AI worker wired to `createLocalAiWorkerHandler` and a mock transformers pipeline. */
export function createReadyWorker(
  generateFn: (
    messages: unknown,
    opts?: ReadyWorkerGenerateOpts,
  ) => Promise<unknown>,
  backend: 'webgpu' | 'wasm' = 'webgpu',
): {
  worker: MockWorker;
  responses: LocalAiWorkerResponse[];
} {
  const responses: LocalAiWorkerResponse[] = [];
  const handler = createLocalAiWorkerHandler(
    (msg) => {
      responses.push(msg);
      worker.onmessage?.({
        data: msg,
      } as MessageEvent<LocalAiWorkerResponse>);
    },
    {
      loadTransformers: async () =>
        ({
          pipeline: async () => generateFn,
        }) as unknown as TransformersModuleLike,
      getNavigator: () =>
        backend === 'webgpu'
          ? {
              gpu: {
                requestAdapter: async () => ({
                  features: new Set(['shader-f16']),
                  requestDevice: async () => ({ destroy: vi.fn() }),
                }),
              },
            }
          : undefined,
      isWasmSupported: () => true,
    },
  );
  const worker = new MockWorker(handler);
  return { worker, responses };
}
