import {
  ABI_STATUS,
  type CaptureFormat,
  type CaptureIndex,
  type PacketMeta,
  type SerializedError,
  type WasmErrorCode,
} from './types.ts';

export const ABI_HEADER_LEN = 16;
export const ABI_RECORD_LEN = 36;
const FLAG_TRUNCATED = 1;

export interface WasmAbiExports {
  readonly memory: WebAssembly.Memory;
  alloc(len: number): number;
  dealloc(ptr: number, len: number): void;
  parse_capture(ptr: number, len: number): number;
  result_ptr?: () => number;
  result_len?: () => number;
}

export class WasmAbiError extends Error {
  readonly code: WasmErrorCode;
  readonly status?: number;

  constructor(code: WasmErrorCode, message: string, status?: number) {
    super(message);
    this.name = 'WasmAbiError';
    this.code = code;
    this.status = status;
  }
}

export function serializeError(err: unknown): SerializedError {
  if (err instanceof WasmAbiError) {
    return {
      code: err.code,
      message: err.message,
      ...(err.status !== undefined ? { status: err.status } : {}),
    };
  }
  if (err instanceof Error) {
    return { code: 'WORKER_ERROR', message: err.message };
  }
  return { code: 'WORKER_ERROR', message: String(err) };
}

const STATUS_ERROR_MAP: Record<number, { code: WasmErrorCode; message: string }> = {
  [ABI_STATUS.NULL_OR_EMPTY]: {
    code: 'NULL_OR_EMPTY',
    message: 'Capture buffer is empty or null',
  },
  [ABI_STATUS.TOO_SHORT]: {
    code: 'TOO_SHORT',
    message: 'Capture buffer is too short to contain a valid header',
  },
  [ABI_STATUS.INVALID_MAGIC]: {
    code: 'INVALID_MAGIC',
    message: 'Unrecognized capture magic bytes (expected .pcap or .pcapng)',
  },
  [ABI_STATUS.UNSUPPORTED_VERSION]: {
    code: 'UNSUPPORTED_VERSION',
    message: 'Unsupported capture format version',
  },
  [ABI_STATUS.INVALID_TIMESTAMP]: {
    code: 'INVALID_TIMESTAMP',
    message: 'Invalid packet timestamp encountered in capture',
  },
  [ABI_STATUS.CORRUPT_HEADER]: {
    code: 'CORRUPT_HEADER',
    message: 'Corrupt capture header or block length',
  },
  [ABI_STATUS.ALLOC_FAILED]: {
    code: 'ALLOC_FAILED',
    message: 'WASM linear-memory allocation failed',
  },
  [ABI_STATUS.OUT_OF_BOUNDS]: {
    code: 'OUT_OF_BOUNDS',
    message: 'WASM linear-memory span out of bounds',
  },
};

export function statusToError(status: number): WasmAbiError {
  const mapped = STATUS_ERROR_MAP[status];
  if (mapped) {
    return new WasmAbiError(mapped.code, mapped.message, status);
  }
  return new WasmAbiError(
    'INCOMPATIBLE_ABI',
    `Unexpected WASM ABI status code: ${status}`,
    status,
  );
}

function decodeFormat(code: number): CaptureFormat {
  switch (code) {
    case 1:
      return 'pcap';
    case 2:
      return 'pcapng';
    default:
      return 'unknown';
  }
}

/** Validates that the instantiated WASM exports expose the required linear-memory ABI. */
export function validateWasmExports(raw: unknown): WasmAbiExports {
  if (typeof raw !== 'object' || raw === null) {
    throw new WasmAbiError(
      'INCOMPATIBLE_ABI',
      'WASM module exports object is missing',
    );
  }
  const exports = raw as Record<string, unknown>;
  const missing: string[] = [];

  if (!(exports.memory instanceof WebAssembly.Memory)) {
    missing.push('memory');
  }
  for (const fnName of ['alloc', 'dealloc', 'parse_capture'] as const) {
    if (typeof exports[fnName] !== 'function') {
      missing.push(fnName);
    }
  }

  if (missing.length > 0) {
    throw new WasmAbiError(
      'INCOMPATIBLE_ABI',
      `WASM module missing required exports: ${missing.join(', ')}`,
    );
  }

  return exports as unknown as WasmAbiExports;
}

/** Decodes the 16-byte header + 36*N little-endian packet index buffer. */
export function decodeCaptureResult(bytes: Uint8Array): CaptureIndex {
  if (bytes.byteLength < ABI_HEADER_LEN) {
    throw new WasmAbiError(
      'INVALID_RESULT_BUFFER',
      `Result buffer shorter than ${ABI_HEADER_LEN} bytes`,
    );
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const status = view.getUint32(0, true);
  if (status !== ABI_STATUS.OK) {
    throw statusToError(status);
  }

  const format = decodeFormat(view.getUint32(4, true));
  const packetCount = view.getUint32(8, true);
  const flags = view.getUint32(12, true);
  const expectedBytes = ABI_HEADER_LEN + packetCount * ABI_RECORD_LEN;

  if (bytes.byteLength < expectedBytes) {
    throw new WasmAbiError(
      'INVALID_RESULT_BUFFER',
      `Result buffer truncated: expected ${expectedBytes} bytes, got ${bytes.byteLength}`,
    );
  }

  const packets: PacketMeta[] = new Array(packetCount);
  for (let i = 0; i < packetCount; i += 1) {
    const off = ABI_HEADER_LEN + i * ABI_RECORD_LEN;
    packets[i] = {
      index: view.getUint32(off, true),
      tsSec: Number(view.getBigUint64(off + 4, true)),
      tsNsec: view.getUint32(off + 12, true),
      capLen: view.getUint32(off + 16, true),
      origLen: view.getUint32(off + 20, true),
      dataOffset: view.getUint32(off + 24, true),
      linkType: view.getUint32(off + 28, true),
      interfaceId: view.getUint32(off + 32, true),
    };
  }

  return {
    format,
    packetCount,
    truncated: (flags & FLAG_TRUNCATED) !== 0,
    packets,
  };
}

/**
 * Copies `input` into WASM linear memory, invokes `parse_capture`, decodes the
 * result buffer, and deterministically `dealloc`s all allocations in `finally`.
 */
export function parseCaptureWithAbi(
  exports: WasmAbiExports,
  input: Uint8Array,
): CaptureIndex {
  const len = input.byteLength;
  if (len === 0) {
    throw new WasmAbiError(
      'NULL_OR_EMPTY',
      'Capture buffer is empty',
      ABI_STATUS.NULL_OR_EMPTY,
    );
  }

  const inPtr = exports.alloc(len);
  if (!Number.isInteger(inPtr) || inPtr <= 0) {
    throw new WasmAbiError(
      'ALLOC_FAILED',
      'WASM alloc returned null pointer',
      ABI_STATUS.ALLOC_FAILED,
    );
  }

  try {
    const memBuf = exports.memory.buffer;
    if (inPtr + len > memBuf.byteLength) {
      throw new WasmAbiError(
        'OUT_OF_BOUNDS',
        'Allocated input span exceeds WASM linear memory',
        ABI_STATUS.OUT_OF_BOUNDS,
      );
    }
    new Uint8Array(memBuf, inPtr, len).set(input);

    const status = exports.parse_capture(inPtr, len);

    if (
      typeof exports.result_ptr === 'function' &&
      typeof exports.result_len === 'function'
    ) {
      const resPtr = exports.result_ptr();
      const resLen = exports.result_len();
      try {
        if (resPtr > 0 && resLen > 0) {
          const curBuf = exports.memory.buffer;
          if (resPtr + resLen > curBuf.byteLength) {
            throw new WasmAbiError(
              'INVALID_RESULT_BUFFER',
              'Result span exceeds WASM linear memory',
            );
          }
          const copy = new Uint8Array(curBuf, resPtr, resLen).slice();
          if (status !== ABI_STATUS.OK) {
            throw statusToError(status);
          }
          return decodeCaptureResult(copy);
        }
        if (status !== ABI_STATUS.OK) {
          throw statusToError(status);
        }
        throw new WasmAbiError(
          'INVALID_RESULT_BUFFER',
          'WASM parse_capture succeeded without publishing a result buffer',
        );
      } finally {
        if (resPtr > 0 && resLen > 0) {
          exports.dealloc(resPtr, resLen);
        }
      }
    }

    if (status !== ABI_STATUS.OK) {
      throw statusToError(status);
    }

    return {
      format: 'unknown',
      packetCount: 0,
      truncated: false,
      packets: [],
    };
  } finally {
    exports.dealloc(inPtr, len);
  }
}
