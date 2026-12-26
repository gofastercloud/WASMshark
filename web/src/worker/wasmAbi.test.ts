import { describe, expect, it } from 'vitest';
import { ABI_STATUS } from './types.ts';
import {
  ABI_HEADER_LEN,
  ABI_RECORD_LEN,
  parseCaptureWithAbi,
  sliceFrameBytes,
  validateWasmExports,
  WasmAbiError,
  type WasmAbiExports,
} from './wasmAbi.ts';

interface AllocRecord {
  ptr: number;
  len: number;
}

function createMockAbi(options?: {
  onParse?: (
    mem: WebAssembly.Memory,
    inPtr: number,
    inLen: number,
    alloc: (len: number) => number,
  ) => { status: number; resPtr: number; resLen: number };
  returnNullAlloc?: boolean;
}) {
  const memory = new WebAssembly.Memory({ initial: 1 });
  let nextPtr = 64;
  const active = new Map<number, number>();
  const allocs: AllocRecord[] = [];
  const deallocs: AllocRecord[] = [];
  let lastResPtr = 0;
  let lastResLen = 0;

  const alloc = (len: number): number => {
    if (options?.returnNullAlloc) {
      return 0;
    }
    const ptr = nextPtr;
    nextPtr += len + 16;
    active.set(ptr, len);
    allocs.push({ ptr, len });
    return ptr;
  };

  const dealloc = (ptr: number, len: number): void => {
    deallocs.push({ ptr, len });
    if (active.get(ptr) === len) {
      active.delete(ptr);
    }
  };

  const exports: WasmAbiExports = {
    memory,
    alloc,
    dealloc,
    parse_capture: (ptr: number, len: number): number => {
      if (options?.onParse) {
        const res = options.onParse(memory, ptr, len, alloc);
        lastResPtr = res.resPtr;
        lastResLen = res.resLen;
        return res.status;
      }
      return ABI_STATUS.OK;
    },
    result_ptr: () => lastResPtr,
    result_len: () => lastResLen,
  };

  return { exports, memory, allocs, deallocs, active };
}

function encodeResultBuffer(
  memory: WebAssembly.Memory,
  ptr: number,
  opts: {
    status: number;
    format: number;
    truncated?: boolean;
    packets?: Array<{
      index: number;
      tsSec: bigint;
      tsNsec: number;
      capLen: number;
      origLen: number;
      dataOffset: number;
      linkType: number;
      interfaceId: number;
    }>;
  },
): number {
  const packets = opts.packets ?? [];
  const total = ABI_HEADER_LEN + packets.length * ABI_RECORD_LEN;
  const view = new DataView(memory.buffer, ptr, total);
  view.setUint32(0, opts.status, true);
  view.setUint32(4, opts.format, true);
  view.setUint32(8, packets.length, true);
  view.setUint32(12, opts.truncated ? 1 : 0, true);

  for (let i = 0; i < packets.length; i += 1) {
    const p = packets[i]!;
    const off = ABI_HEADER_LEN + i * ABI_RECORD_LEN;
    view.setUint32(off, p.index, true);
    view.setBigUint64(off + 4, p.tsSec, true);
    view.setUint32(off + 12, p.tsNsec, true);
    view.setUint32(off + 16, p.capLen, true);
    view.setUint32(off + 20, p.origLen, true);
    view.setUint32(off + 24, p.dataOffset, true);
    view.setUint32(off + 28, p.linkType, true);
    view.setUint32(off + 32, p.interfaceId, true);
  }
  return total;
}

describe('validateWasmExports', () => {
  it('rejects null and missing required exports with INCOMPATIBLE_ABI', () => {
    expect(() => validateWasmExports(null)).toThrowError(WasmAbiError);

    try {
      validateWasmExports({ memory: new WebAssembly.Memory({ initial: 1 }) });
      expect.unreachable();
    } catch (err) {
      expect(err).toBeInstanceOf(WasmAbiError);
      expect((err as WasmAbiError).code).toBe('INCOMPATIBLE_ABI');
      expect((err as WasmAbiError).message).toContain('alloc');
      expect((err as WasmAbiError).message).toContain('dealloc');
      expect((err as WasmAbiError).message).toContain('parse_capture');
    }
  });
});

describe('parseCaptureWithAbi', () => {
  it('copies input, decodes packet index, and deallocs input and result symmetrically', () => {
    let observedBytes: Uint8Array | null = null;
    const mock = createMockAbi({
      onParse: (memory, inPtr, inLen, alloc) => {
        observedBytes = new Uint8Array(memory.buffer, inPtr, inLen).slice();
        const resLen = ABI_HEADER_LEN + ABI_RECORD_LEN;
        const resPtr = alloc(resLen);
        encodeResultBuffer(memory, resPtr, {
          status: ABI_STATUS.OK,
          format: 2,
          truncated: true,
          packets: [
            {
              index: 0,
              tsSec: 1_700_000_000n,
              tsNsec: 250_000_000,
              capLen: 42,
              origLen: 64,
              dataOffset: 96,
              linkType: 101,
              interfaceId: 1,
            },
          ],
        });
        return { status: ABI_STATUS.OK, resPtr, resLen };
      },
    });

    const input = new Uint8Array([0x0a, 0x0d, 0x0d, 0x0a, 0x1c, 0x00]);
    const result = parseCaptureWithAbi(mock.exports, input);

    expect(observedBytes).toEqual(input);
    expect(result).toEqual({
      format: 'pcapng',
      packetCount: 1,
      truncated: true,
      packets: [
        {
          index: 0,
          tsSec: 1_700_000_000,
          tsNsec: 250_000_000,
          capLen: 42,
          origLen: 64,
          dataOffset: 96,
          linkType: 101,
          interfaceId: 1,
        },
      ],
    });
    expect(mock.allocs).toHaveLength(2);
    expect(mock.deallocs).toHaveLength(2);
    expect(mock.active.size).toBe(0);
  });

  it('deallocs all allocations on non-zero status and trap error paths', () => {
    const statusMock = createMockAbi({
      onParse: (memory, _inPtr, _inLen, alloc) => {
        const resPtr = alloc(ABI_HEADER_LEN);
        encodeResultBuffer(memory, resPtr, {
          status: ABI_STATUS.INVALID_MAGIC,
          format: 0,
        });
        return {
          status: ABI_STATUS.INVALID_MAGIC,
          resPtr,
          resLen: ABI_HEADER_LEN,
        };
      },
    });

    try {
      parseCaptureWithAbi(statusMock.exports, new Uint8Array([1, 2, 3, 4]));
      expect.unreachable();
    } catch (err) {
      expect(err).toBeInstanceOf(WasmAbiError);
      expect((err as WasmAbiError).code).toBe('INVALID_MAGIC');
      expect((err as WasmAbiError).status).toBe(ABI_STATUS.INVALID_MAGIC);
    }
    expect(statusMock.active.size).toBe(0);
    expect(statusMock.deallocs).toHaveLength(2);

    const trapMock = createMockAbi({
      onParse: () => {
        throw new Error('wasm unreachable');
      },
    });
    expect(() =>
      parseCaptureWithAbi(trapMock.exports, new Uint8Array([1, 2, 3, 4])),
    ).toThrow('wasm unreachable');
    expect(trapMock.active.size).toBe(0);
    expect(trapMock.deallocs).toHaveLength(1);
  });

  it('rejects empty buffers and null allocs without leaking', () => {
    const mock = createMockAbi({ returnNullAlloc: true });
    expect(() =>
      parseCaptureWithAbi(mock.exports, new Uint8Array(0)),
    ).toThrowError(WasmAbiError);
    expect(mock.allocs).toHaveLength(0);

    try {
      parseCaptureWithAbi(mock.exports, new Uint8Array([0xd4, 0xc3, 0xb2, 0xa1]));
      expect.unreachable();
    } catch (err) {
      expect((err as WasmAbiError).code).toBe('ALLOC_FAILED');
    }
    expect(mock.deallocs).toHaveLength(0);
  });

  it('sliceFrameBytes clamps bounds and guards non-finite inputs', () => {
    const input = new Uint8Array([10, 20, 30, 40, 50]);
    const valid = sliceFrameBytes(input, 1, 3);
    expect(Array.from(valid)).toEqual([20, 30, 40]);
    expect(valid.buffer).toBe(input.buffer);

    expect(Array.from(sliceFrameBytes(input, -2, 3))).toEqual([10, 20, 30]);
    expect(Array.from(sliceFrameBytes(input, 3, 99))).toEqual([40, 50]);
    expect(sliceFrameBytes(input, Number.NaN, 2)).toHaveLength(0);
    expect(sliceFrameBytes(input, 1, Number.POSITIVE_INFINITY)).toHaveLength(0);
  });
});
