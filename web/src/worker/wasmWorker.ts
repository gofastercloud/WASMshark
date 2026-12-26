import type {
  CaptureFormat,
  DissectedCapture,
  DissectedPacket,
  DissectedSession,
  PacketMeta,
  WorkerRequest,
  WorkerResponse,
} from './types.ts';
import {
  dissectCaptureWithAbi,
  parseCaptureWithAbi,
  serializeError,
  validateWasmExports,
  WasmAbiError,
  type WasmAbiExports,
} from './wasmAbi.ts';
import { ABI_STATUS } from './types.ts';

export const WASM_BINARY_PATH = '/wasm/wasmshark.wasm';
export const DISSECT_CHUNK_THRESHOLD_BYTES = 64 * 1024 * 1024;

const PCAP_GLOBAL_HEADER_LEN = 24;
const PCAP_RECORD_HEADER_LEN = 16;
const PCAPNG_SHB_TYPE = 0x0a0d0d0a;
const PCAPNG_IDB_TYPE = 0x00000001;
const PCAPNG_BOM = 0x1a2b3c4d;
const PCAPNG_MIN_BLOCK_LEN = 12;

interface CaptureChunkPlan {
  readonly preamble: Uint8Array;
  readonly dataStart: number;
  readonly dataEnd: number;
}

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

function detectPcapEndianness(
  view: DataView,
): { readonly littleEndian: boolean } | null {
  if (view.byteLength < 4) {
    return null;
  }
  const beMagic = view.getUint32(0, false);
  if (beMagic === 0xa1b2c3d4 || beMagic === 0xa1b23c4d) {
    return { littleEndian: false };
  }
  if (beMagic === 0xd4c3b2a1 || beMagic === 0x4d3cb2a1) {
    return { littleEndian: true };
  }
  return null;
}

function planPcapChunks(
  input: Uint8Array,
  view: DataView,
  littleEndian: boolean,
  maxChunkBytes: number,
): CaptureChunkPlan[] {
  if (input.byteLength < PCAP_GLOBAL_HEADER_LEN) {
    throw new WasmAbiError(
      'TOO_SHORT',
      'PCAP capture shorter than 24-byte global header',
      ABI_STATUS.TOO_SHORT,
    );
  }
  const preamble = input.subarray(0, PCAP_GLOBAL_HEADER_LEN);
  const payloadLimit = Math.max(1, maxChunkBytes - PCAP_GLOBAL_HEADER_LEN);
  const chunks: CaptureChunkPlan[] = [];

  let pos = PCAP_GLOBAL_HEADER_LEN;
  let chunkStart = pos;

  while (pos < input.byteLength) {
    if (pos + PCAP_RECORD_HEADER_LEN > input.byteLength) {
      throw new WasmAbiError(
        'CORRUPT_HEADER',
        'Truncated PCAP packet header',
        ABI_STATUS.CORRUPT_HEADER,
      );
    }
    const inclLen = view.getUint32(pos + 8, littleEndian);
    const recordEnd = pos + PCAP_RECORD_HEADER_LEN + inclLen;
    if (recordEnd > input.byteLength || recordEnd <= pos) {
      throw new WasmAbiError(
        'CORRUPT_HEADER',
        'PCAP packet record length exceeds capture bounds',
        ABI_STATUS.CORRUPT_HEADER,
      );
    }
    if (pos > chunkStart && recordEnd - chunkStart > payloadLimit) {
      chunks.push({ preamble, dataStart: chunkStart, dataEnd: pos });
      chunkStart = pos;
    }
    pos = recordEnd;
  }

  if (pos > chunkStart) {
    chunks.push({ preamble, dataStart: chunkStart, dataEnd: pos });
  }
  return chunks;
}

function detectPcapngEndianness(view: DataView, offset: number): boolean {
  if (offset + PCAPNG_MIN_BLOCK_LEN > view.byteLength) {
    throw new WasmAbiError(
      'CORRUPT_HEADER',
      'Truncated PCAPNG Section Header Block',
      ABI_STATUS.CORRUPT_HEADER,
    );
  }
  if (view.getUint32(offset + 8, true) === PCAPNG_BOM) {
    return true;
  }
  if (view.getUint32(offset + 8, false) === PCAPNG_BOM) {
    return false;
  }
  throw new WasmAbiError(
    'CORRUPT_HEADER',
    'Invalid PCAPNG Section Header Block byte-order magic',
    ABI_STATUS.CORRUPT_HEADER,
  );
}

function readPcapngBlockLen(
  view: DataView,
  offset: number,
  littleEndian: boolean,
  totalBytes: number,
): number {
  if (offset + PCAPNG_MIN_BLOCK_LEN > totalBytes) {
    throw new WasmAbiError(
      'CORRUPT_HEADER',
      'Truncated PCAPNG block header',
      ABI_STATUS.CORRUPT_HEADER,
    );
  }
  const blockLen = view.getUint32(offset + 4, littleEndian);
  if (
    blockLen < PCAPNG_MIN_BLOCK_LEN ||
    (blockLen & 3) !== 0 ||
    offset + blockLen > totalBytes
  ) {
    throw new WasmAbiError(
      'CORRUPT_HEADER',
      `Invalid PCAPNG block length (${blockLen}) at offset ${offset}`,
      ABI_STATUS.CORRUPT_HEADER,
    );
  }
  return blockLen;
}

function planPcapngChunks(
  input: Uint8Array,
  view: DataView,
  maxChunkBytes: number,
): CaptureChunkPlan[] {
  let littleEndian = detectPcapngEndianness(view, 0);
  const shbLen = readPcapngBlockLen(view, 0, littleEndian, input.byteLength);

  let preambleEnd = shbLen;
  while (preambleEnd < input.byteLength) {
    if (preambleEnd + PCAPNG_MIN_BLOCK_LEN > input.byteLength) {
      throw new WasmAbiError(
        'CORRUPT_HEADER',
        'Truncated PCAPNG block after SHB',
        ABI_STATUS.CORRUPT_HEADER,
      );
    }
    const nextType = view.getUint32(preambleEnd, littleEndian);
    if (nextType !== PCAPNG_IDB_TYPE) {
      break;
    }
    const idbLen = readPcapngBlockLen(
      view,
      preambleEnd,
      littleEndian,
      input.byteLength,
    );
    preambleEnd += idbLen;
  }

  let preamble = input.subarray(0, preambleEnd);
  let pos = preambleEnd;
  let chunkStart = pos;
  const chunks: CaptureChunkPlan[] = [];

  while (pos < input.byteLength) {
    if (pos + PCAPNG_MIN_BLOCK_LEN > input.byteLength) {
      throw new WasmAbiError(
        'CORRUPT_HEADER',
        'Truncated PCAPNG block header',
        ABI_STATUS.CORRUPT_HEADER,
      );
    }
    const blockTypeBe = view.getUint32(pos, false);
    if (blockTypeBe === PCAPNG_SHB_TYPE) {
      if (pos > chunkStart) {
        chunks.push({ preamble, dataStart: chunkStart, dataEnd: pos });
      }
      littleEndian = detectPcapngEndianness(view, pos);
      const newShbLen = readPcapngBlockLen(
        view,
        pos,
        littleEndian,
        input.byteLength,
      );
      let newPreambleEnd = pos + newShbLen;
      while (newPreambleEnd < input.byteLength) {
        if (newPreambleEnd + PCAPNG_MIN_BLOCK_LEN > input.byteLength) {
          throw new WasmAbiError(
            'CORRUPT_HEADER',
            'Truncated PCAPNG block after SHB',
            ABI_STATUS.CORRUPT_HEADER,
          );
        }
        if (view.getUint32(newPreambleEnd, littleEndian) !== PCAPNG_IDB_TYPE) {
          break;
        }
        newPreambleEnd += readPcapngBlockLen(
          view,
          newPreambleEnd,
          littleEndian,
          input.byteLength,
        );
      }
      preamble = input.subarray(pos, newPreambleEnd);
      pos = newPreambleEnd;
      chunkStart = pos;
      continue;
    }

    const blockLen = readPcapngBlockLen(
      view,
      pos,
      littleEndian,
      input.byteLength,
    );
    const blockEnd = pos + blockLen;
    const payloadLimit = Math.max(1, maxChunkBytes - preamble.byteLength);
    if (pos > chunkStart && blockEnd - chunkStart > payloadLimit) {
      chunks.push({ preamble, dataStart: chunkStart, dataEnd: pos });
      chunkStart = pos;
    }
    pos = blockEnd;
  }

  if (pos > chunkStart) {
    chunks.push({ preamble, dataStart: chunkStart, dataEnd: pos });
  }
  return chunks;
}

function sliceOriginalFrameBytes(
  input: Uint8Array,
  origOffset: number,
  capLen: number,
): Uint8Array {
  if (!Number.isFinite(origOffset) || !Number.isFinite(capLen)) {
    return new Uint8Array(0);
  }
  const start = Math.max(0, Math.min(input.byteLength, Math.trunc(origOffset)));
  const safeCapLen = Math.max(0, Math.trunc(capLen));
  const end = Math.max(start, Math.min(input.byteLength, start + safeCapLen));
  return input.subarray(start, end);
}

/**
 * Splits a large PCAP or PCAPNG capture at packet/block boundaries, dissects
 * each chunk via `dissectCaptureWithAbi`, and merges packets, original-buffer
 * zero-copy `bytes` views, and non-colliding `flow_id`s.
 */
export function dissectCaptureChunked(
  abi: WasmAbiExports,
  input: Uint8Array,
  maxChunkBytes: number = DISSECT_CHUNK_THRESHOLD_BYTES,
): DissectedCapture {
  if (input.byteLength < 4) {
    return dissectCaptureWithAbi(abi, input);
  }
  const view = new DataView(input.buffer, input.byteOffset, input.byteLength);
  const pcapEndian = detectPcapEndianness(view);
  let plans: CaptureChunkPlan[];
  if (pcapEndian) {
    plans = planPcapChunks(
      input,
      view,
      pcapEndian.littleEndian,
      maxChunkBytes,
    );
  } else if (view.getUint32(0, false) === PCAPNG_SHB_TYPE) {
    plans = planPcapngChunks(input, view, maxChunkBytes);
  } else {
    throw new WasmAbiError(
      'INVALID_MAGIC',
      'Unrecognized capture magic bytes (expected .pcap or .pcapng)',
      ABI_STATUS.INVALID_MAGIC,
    );
  }

  if (plans.length === 0) {
    return dissectCaptureWithAbi(abi, input);
  }

  let detectedFormat: CaptureFormat = pcapEndian ? 'pcap' : 'pcapng';
  let truncated = false;
  let nextPacketIndex = 0;
  let nextFlowId = 1;
  const mergedPackets: DissectedPacket[] = [];
  const mergedPacketMetas: PacketMeta[] = [];
  const mergedSessions: DissectedSession[] = [];

  for (const plan of plans) {
    const dataSlice = input.subarray(plan.dataStart, plan.dataEnd);
    const chunkBuf = new Uint8Array(
      plan.preamble.byteLength + dataSlice.byteLength,
    );
    chunkBuf.set(plan.preamble, 0);
    chunkBuf.set(dataSlice, plan.preamble.byteLength);

    const chunkResult = dissectCaptureWithAbi(abi, chunkBuf);
    if (chunkResult.index.format !== 'unknown') {
      detectedFormat = chunkResult.index.format;
    }
    if (chunkResult.index.truncated) {
      truncated = true;
    }

    const chunkFlowIdMap = new Map<number, number>();
    const mapFlowId = (localId: number): number => {
      let mapped = chunkFlowIdMap.get(localId);
      if (mapped === undefined) {
        mapped = nextFlowId;
        nextFlowId += 1;
        chunkFlowIdMap.set(localId, mapped);
      }
      return mapped;
    };

    for (const sess of chunkResult.sessions) {
      mergedSessions.push({
        ...sess,
        flow_id: mapFlowId(sess.flow_id),
      });
    }

    const preambleLen = plan.preamble.byteLength;
    for (const pkt of chunkResult.packets) {
      const remappedIndex = nextPacketIndex;
      nextPacketIndex += 1;
      const origDataOffset =
        plan.dataStart + (pkt.meta.dataOffset - preambleLen);
      const remappedMeta: PacketMeta = {
        ...pkt.meta,
        index: remappedIndex,
        dataOffset: origDataOffset,
      };
      mergedPacketMetas.push(remappedMeta);
      mergedPackets.push({
        ...pkt,
        meta: remappedMeta,
        bytes: sliceOriginalFrameBytes(input, origDataOffset, pkt.meta.capLen),
        flow: pkt.flow
          ? {
              ...pkt.flow,
              flow_id: mapFlowId(pkt.flow.flow_id),
            }
          : null,
      });
    }
  }

  return {
    index: {
      format: detectedFormat,
      packetCount: mergedPackets.length,
      truncated,
      packets: mergedPacketMetas,
    },
    packets: mergedPackets,
    sessions: mergedSessions,
  };
}

function isMemoryExhaustionError(err: unknown): boolean {
  if (err instanceof WasmAbiError && err.code === 'ALLOC_FAILED') {
    return true;
  }
  if (err instanceof RangeError) {
    return true;
  }
  if (err instanceof Error) {
    const msg = err.message.toLowerCase();
    return (
      msg.includes('out of memory') ||
      msg.includes('alloc_failed') ||
      msg.includes('cannot grow')
    );
  }
  return false;
}

interface WorkerScopeLike {
  onmessage: ((event: MessageEvent<WorkerRequest>) => void) | null;
  postMessage(message: WorkerResponse, transfer?: Transferable[]): void;
}

export interface WorkerMessageHandlerOptions {
  readonly chunkThresholdBytes?: number;
}

/** Creates the message handler used by the dedicated WASM Web Worker. */
export function createWorkerMessageHandler(
  getAbi: () => Promise<WasmAbiExports>,
  postResponse: (response: WorkerResponse, transfer?: Transferable[]) => void,
  options?: WorkerMessageHandlerOptions,
): (event: Pick<MessageEvent<WorkerRequest>, 'data'>) => Promise<void> {
  const chunkThresholdBytes =
    options?.chunkThresholdBytes ?? DISSECT_CHUNK_THRESHOLD_BYTES;

  return async (event) => {
    const req = event.data;
    try {
      const abi = await getAbi();
      if (req.type === 'dissect') {
        const input = new Uint8Array(req.buffer);
        let result: DissectedCapture;
        if (input.byteLength > chunkThresholdBytes) {
          result = dissectCaptureChunked(abi, input, chunkThresholdBytes);
        } else {
          try {
            result = dissectCaptureWithAbi(abi, input);
          } catch (err) {
            if (!isMemoryExhaustionError(err)) {
              throw err;
            }
            const fallbackChunkBytes = Math.min(
              chunkThresholdBytes,
              Math.max(1, Math.floor(input.byteLength / 2)),
            );
            result = dissectCaptureChunked(abi, input, fallbackChunkBytes);
          }
        }
        const transfer: Transferable[] | undefined =
          req.buffer.byteLength > 0 ? [req.buffer] : undefined;
        postResponse(
          { id: req.id, type: 'dissect', ok: true, result },
          transfer,
        );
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
  maybeWorkerScope.onmessage = createWorkerMessageHandler(
    getAbi,
    (msg, transfer) =>
      transfer
        ? maybeWorkerScope.postMessage!(msg, transfer)
        : maybeWorkerScope.postMessage!(msg),
  );
}
