import { describe, expect, it } from 'vitest';
import { createWasmWorkerClient, type WorkerLike } from './client.ts';
import type { CaptureIndex, WorkerRequest, WorkerResponse } from './types.ts';
import { WasmAbiError } from './wasmAbi.ts';
import { loadWasmAbi, WASM_BINARY_PATH } from './wasmWorker.ts';

class MockWorker implements WorkerLike {
  onmessage: ((event: MessageEvent<WorkerResponse>) => void) | null = null;
  onerror: ((event: ErrorEvent) => void) | null = null;
  readonly posted: Array<{ message: WorkerRequest; transfer: Transferable[] }> =
    [];
  terminated = false;

  postMessage(message: unknown, transfer: Transferable[] = []): void {
    this.posted.push({ message: message as WorkerRequest, transfer });
  }

  emitResponse(response: WorkerResponse): void {
    this.onmessage?.({ data: response } as MessageEvent<WorkerResponse>);
  }

  emitError(message: string): void {
    this.onerror?.({ message } as ErrorEvent);
  }

  terminate(): void {
    this.terminated = true;
  }
}

describe('createWasmWorkerClient', () => {
  it('correlates out-of-order responses by request ID and transfers ArrayBuffers', async () => {
    const worker = new MockWorker();
    const client = createWasmWorkerClient(() => worker);

    const buf1 = new Uint8Array([1, 2, 3]).buffer;
    const buf2 = new Uint8Array([4, 5, 6]).buffer;

    const p1 = client.parseCapture(buf1);
    const p2 = client.parseCapture(buf2);

    expect(worker.posted).toHaveLength(2);
    expect(worker.posted[0]!.transfer).toEqual([buf1]);
    expect(worker.posted[1]!.transfer).toEqual([buf2]);

    const res2: CaptureIndex = {
      format: 'pcapng',
      packetCount: 0,
      truncated: false,
      packets: [],
    };
    const res1: CaptureIndex = {
      format: 'pcap',
      packetCount: 0,
      truncated: false,
      packets: [],
    };

    worker.emitResponse({ id: worker.posted[1]!.message.id, ok: true, result: res2 });
    worker.emitResponse({ id: worker.posted[0]!.message.id, ok: true, result: res1 });

    expect(await p1).toEqual(res1);
    expect(await p2).toEqual(res2);
  });

  it('propagates worker errors and rejects pending requests on termination', async () => {
    const worker = new MockWorker();
    const client = createWasmWorkerClient(() => worker);

    const pErr = client.parseCapture(new Uint8Array([1]).buffer);
    worker.emitResponse({
      id: worker.posted[0]!.message.id,
      ok: false,
      error: { code: 'INVALID_MAGIC', message: 'bad magic', status: 3 },
    });

    await expect(pErr).rejects.toMatchObject({
      name: 'WasmAbiError',
      code: 'INVALID_MAGIC',
      status: 3,
    });

    const pPending = client.parseCapture(new Uint8Array([2]).buffer);
    client.terminate();
    expect(worker.terminated).toBe(true);
    await expect(pPending).rejects.toMatchObject({ code: 'WORKER_TERMINATED' });
    await expect(
      client.parseCapture(new Uint8Array([3]).buffer),
    ).rejects.toMatchObject({ code: 'WORKER_TERMINATED' });
  });

  it('rejects all pending requests when worker emits an error event', async () => {
    const worker = new MockWorker();
    const client = createWasmWorkerClient(() => worker);
    const pending = client.parseCapture(new Uint8Array([9]).buffer);

    worker.emitError('worker crashed');
    await expect(pending).rejects.toBeInstanceOf(WasmAbiError);
  });
});

describe('loadWasmAbi', () => {
  it('fetches only same-origin /wasm/wasmshark.wasm and supports ArrayBuffer fallback', async () => {
    const fetchedUrls: string[] = [];
    // Minimal valid WASM binary exporting memory, alloc, dealloc, parse_capture:
    // Generated from standard WASM32 binary encoding (magic + version + type/func/memory/export/code).
    const wasmBytes = new Uint8Array([
      0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
      // Type section: 0: (i32)->i32, 1: (i32,i32)->(), 2: (i32,i32)->i32
      0x01, 0x11, 0x03,
      0x60, 0x01, 0x7f, 0x01, 0x7f,
      0x60, 0x02, 0x7f, 0x7f, 0x00,
      0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
      // Function section: 3 functions (types 0, 1, 2)
      0x03, 0x04, 0x03, 0x00, 0x01, 0x02,
      // Memory section: 1 memory, min 1 page
      0x05, 0x03, 0x01, 0x00, 0x01,
      // Export section: memory, alloc, dealloc, parse_capture
      0x07, 0x2c, 0x04,
      0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
      0x05, 0x61, 0x6c, 0x6c, 0x6f, 0x63, 0x00, 0x00,
      0x07, 0x64, 0x65, 0x61, 0x6c, 0x6c, 0x6f, 0x63, 0x00, 0x01,
      0x0d, 0x70, 0x61, 0x72, 0x73, 0x65, 0x5f, 0x63, 0x61, 0x70, 0x74, 0x75, 0x72, 0x65, 0x00, 0x02,
      // Code section: bodies returning 0 / void
      0x0a, 0x0e, 0x03,
      0x04, 0x00, 0x41, 0x00, 0x0b,
      0x02, 0x00, 0x0b,
      0x04, 0x00, 0x41, 0x00, 0x0b,
    ]);

    const fakeFetch = (async (input: RequestInfo | URL) => {
      fetchedUrls.push(String(input));
      return new Response(wasmBytes, {
        status: 200,
        headers: { 'Content-Type': 'application/octet-stream' },
      });
    }) as typeof fetch;

    const exports = await loadWasmAbi(WASM_BINARY_PATH, fakeFetch);
    expect(fetchedUrls).toEqual(['/wasm/wasmshark.wasm']);
    expect(fetchedUrls[0]!.startsWith('/')).toBe(true);
    expect(exports.memory).toBeInstanceOf(WebAssembly.Memory);
    expect(typeof exports.alloc).toBe('function');
    expect(typeof exports.dealloc).toBe('function');
    expect(typeof exports.parse_capture).toBe('function');
  });
});
