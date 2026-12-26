import { describe, expect, it } from 'vitest';
import type { DissectionNode } from '../components/inspector/index.ts';
import { compileFilter } from '../filter/index.ts';
import { createWasmWorkerClient, type WorkerLike } from './client.ts';
import {
  buildDatasetFromDissectedCapture,
  mapPostureToTlsPostureValue,
} from './datasetAdapter.ts';
import {
  ABI_STATUS,
  type DissectedCapture,
  type DissectedPostureReport,
  type WorkerRequest,
  type WorkerResponse,
} from './types.ts';
import {
  dissectCaptureWithAbi,
  WasmAbiError,
  type WasmAbiExports,
} from './wasmAbi.ts';
import {
  createWorkerMessageHandler,
  DISSECT_CHUNK_THRESHOLD_BYTES,
  dissectCaptureChunked,
} from './wasmWorker.ts';

interface AllocRecord {
  readonly ptr: number;
  readonly len: number;
}

function createMockDissectAbi(options?: {
  onDissect?: (
    mem: WebAssembly.Memory,
    inPtr: number,
    inLen: number,
    alloc: (len: number) => number,
  ) => { status: number; resPtr: number; resLen: number };
  omitDissectExport?: boolean;
}) {
  const memory = new WebAssembly.Memory({ initial: 2 });
  let nextPtr = 64;
  const active = new Map<number, number>();
  const allocs: AllocRecord[] = [];
  const deallocs: AllocRecord[] = [];
  let lastResPtr = 0;
  let lastResLen = 0;

  const alloc = (len: number): number => {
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
    parse_capture: () => ABI_STATUS.OK,
    ...(options?.omitDissectExport
      ? {}
      : {
          dissect_capture: (ptr: number, len: number): number => {
            if (options?.onDissect) {
              const res = options.onDissect(memory, ptr, len, alloc);
              lastResPtr = res.resPtr;
              lastResLen = res.resLen;
              return res.status;
            }
            return ABI_STATUS.OK;
          },
        }),
    result_ptr: () => lastResPtr,
    result_len: () => lastResLen,
  };

  return { exports, active, deallocs };
}

function writeUtf8Result(
  mem: WebAssembly.Memory,
  alloc: (len: number) => number,
  text: string,
): { resPtr: number; resLen: number } {
  const bytes = new TextEncoder().encode(text);
  const resPtr = alloc(bytes.byteLength);
  new Uint8Array(mem.buffer, resPtr, bytes.byteLength).set(bytes);
  return { resPtr, resLen: bytes.byteLength };
}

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

  terminate(): void {
    this.terminated = true;
  }
}

function assertNodeByteRanges(
  nodes: readonly DissectionNode[],
  byteLength: number,
): void {
  for (const node of nodes) {
    expect(node.offset).toBeGreaterThanOrEqual(0);
    expect(node.length).toBeGreaterThanOrEqual(0);
    expect(node.offset + node.length).toBeLessThanOrEqual(byteLength);
    if (node.children) {
      assertNodeByteRanges(node.children, byteLength);
    }
  }
}

describe('dissectCaptureWithAbi', () => {
  it('decodes UTF-8 JSON result, slices packet bytes safely, and deallocs all buffers', () => {
    const captureBytes = new Uint8Array(100);
    for (let i = 0; i < captureBytes.length; i += 1) {
      captureBytes[i] = i & 0xff;
    }

    const jsonPayload = JSON.stringify({
      status: ABI_STATUS.OK,
      format: 'pcap',
      truncated: false,
      packet_count: 2,
      packets: [
        {
          index: 0,
          ts_sec: 1700000000,
          ts_nsec: 500,
          cap_len: 10,
          orig_len: 10,
          data_offset: 24,
          link_type: 1,
          interface_id: 0,
          link: null,
          network: null,
          transport: null,
          app: null,
          flow: null,
          tls: null,
          diagnostics: [],
        },
        {
          index: 1,
          ts_sec: 1700000001,
          ts_nsec: 0,
          cap_len: 50,
          orig_len: 50,
          data_offset: 90,
          link_type: 1,
          interface_id: 0,
          link: null,
          network: null,
          transport: null,
          app: null,
          flow: null,
          tls: null,
          diagnostics: [],
        },
      ],
      sessions: [],
    });

    const { exports, active, deallocs } = createMockDissectAbi({
      onDissect: (mem, _ptr, _len, alloc) => {
        const { resPtr, resLen } = writeUtf8Result(mem, alloc, jsonPayload);
        return { status: ABI_STATUS.OK, resPtr, resLen };
      },
    });

    const result = dissectCaptureWithAbi(exports, captureBytes);
    expect(result.index.format).toBe('pcap');
    expect(result.index.packetCount).toBe(2);
    expect(result.packets).toHaveLength(2);
    expect(result.packets[0]!.bytes).toEqual(captureBytes.slice(24, 34));
    expect(result.packets[1]!.bytes).toEqual(captureBytes.slice(90, 100));
    expect(result.packets[0]!.bytes.buffer).toBe(captureBytes.buffer);
    expect(result.packets[1]!.bytes.buffer).toBe(captureBytes.buffer);
    expect(active.size).toBe(0);
    expect(deallocs).toHaveLength(2);
  });

  it('deallocs both input and result buffers in finally on non-zero status and invalid JSON', () => {
    const captureBytes = new Uint8Array([0xd4, 0xc3, 0xb2, 0xa1, 1, 2, 3, 4]);

    const statusAbi = createMockDissectAbi({
      onDissect: (mem, _ptr, _len, alloc) => {
        const { resPtr, resLen } = writeUtf8Result(
          mem,
          alloc,
          JSON.stringify({ status: ABI_STATUS.INVALID_MAGIC }),
        );
        return { status: ABI_STATUS.INVALID_MAGIC, resPtr, resLen };
      },
    });
    expect(() => dissectCaptureWithAbi(statusAbi.exports, captureBytes)).toThrow(
      WasmAbiError,
    );
    expect(statusAbi.active.size).toBe(0);
    expect(statusAbi.deallocs).toHaveLength(2);

    const badJsonAbi = createMockDissectAbi({
      onDissect: (mem, _ptr, _len, alloc) => {
        const { resPtr, resLen } = writeUtf8Result(mem, alloc, '{not-json');
        return { status: ABI_STATUS.OK, resPtr, resLen };
      },
    });
    expect(() =>
      dissectCaptureWithAbi(badJsonAbi.exports, captureBytes),
    ).toThrowError(/not valid JSON/);
    expect(badJsonAbi.active.size).toBe(0);
    expect(badJsonAbi.deallocs).toHaveLength(2);
  });

  it('throws INCOMPATIBLE_ABI when dissect_capture export is missing', () => {
    const { exports } = createMockDissectAbi({ omitDissectExport: true });
    expect(() =>
      dissectCaptureWithAbi(exports, new Uint8Array([1, 2, 3, 4])),
    ).toThrowError(
      expect.objectContaining({
        name: 'WasmAbiError',
        code: 'INCOMPATIBLE_ABI',
      }),
    );
  });
});

describe('WasmWorkerClient.dissectCapture & worker handler', () => {
  it('transfers ArrayBuffer and correlates dissectCapture responses by request ID', async () => {
    const worker = new MockWorker();
    const client = createWasmWorkerClient(() => worker);

    const buf = new Uint8Array([1, 2, 3, 4]).buffer;
    const promise = client.dissectCapture(buf);

    expect(worker.posted).toHaveLength(1);
    expect(worker.posted[0]!.message.type).toBe('dissect');
    expect(worker.posted[0]!.transfer).toEqual([buf]);

    const expected: DissectedCapture = {
      index: { format: 'pcap', packetCount: 0, truncated: false, packets: [] },
      packets: [],
      sessions: [],
    };
    worker.emitResponse({
      id: worker.posted[0]!.message.id,
      type: 'dissect',
      ok: true,
      result: expected,
    });

    expect(await promise).toEqual(expected);
  });

  it('dispatches dissect requests through createWorkerMessageHandler', async () => {
    const responses: Array<{ msg: WorkerResponse; transfer?: Transferable[] }> = [];
    const { exports, active } = createMockDissectAbi({
      onDissect: (mem, _ptr, _len, alloc) => {
        const { resPtr, resLen } = writeUtf8Result(
          mem,
          alloc,
          JSON.stringify({
            status: ABI_STATUS.OK,
            format: 'pcapng',
            truncated: false,
            packet_count: 0,
            packets: [],
            sessions: [],
          }),
        );
        return { status: ABI_STATUS.OK, resPtr, resLen };
      },
    });

    const handler = createWorkerMessageHandler(
      async () => exports,
      (msg, transfer) => responses.push({ msg, transfer }),
    );

    const reqBuffer = new Uint8Array([0x0a, 0x0d, 0x0d, 0x0a]).buffer;
    await handler({
      data: {
        id: 7,
        type: 'dissect',
        buffer: reqBuffer,
      },
    });

    expect(active.size).toBe(0);
    expect(responses).toHaveLength(1);
    expect(responses[0]!.transfer).toEqual([reqBuffer]);
    expect(responses[0]!.msg).toEqual({
      id: 7,
      type: 'dissect',
      ok: true,
      result: {
        index: {
          format: 'pcapng',
          packetCount: 0,
          truncated: false,
          packets: [],
        },
        packets: [],
        sessions: [],
      },
    });
  });

  it('chunks large PCAP and PCAPNG captures, remaps indices/offsets/flow_ids, and falls back on ALLOC_FAILED', async () => {
    expect(DISSECT_CHUNK_THRESHOLD_BYTES).toBe(64 * 1024 * 1024);

    // Build a 3-packet LE PCAP buffer (24-byte header + 3*(16+8) = 96 bytes)
    const pcapBuf = new Uint8Array(24 + 3 * 24);
    const pcapView = new DataView(pcapBuf.buffer);
    pcapView.setUint32(0, 0xd4c3b2a1, false); // LE magic
    for (let i = 0; i < 3; i += 1) {
      const recOff = 24 + i * 24;
      pcapView.setUint32(recOff, 1700000000 + i, true);
      pcapView.setUint32(recOff + 8, 8, true);
      pcapView.setUint32(recOff + 12, 8, true);
      pcapBuf.fill(0x10 + i, recOff + 16, recOff + 24);
    }

    const { exports: pcapAbi, active: pcapActive } = createMockDissectAbi({
      onDissect: (mem, ptr, len, alloc) => {
        const chunk = new Uint8Array(mem.buffer, ptr, len);
        const cv = new DataView(chunk.buffer, chunk.byteOffset, chunk.byteLength);
        const packets = [];
        let pos = 24;
        let idx = 0;
        while (pos < chunk.byteLength) {
          const capLen = cv.getUint32(pos + 8, true);
          packets.push({
            index: idx,
            ts_sec: cv.getUint32(pos, true),
            ts_nsec: 0,
            cap_len: capLen,
            orig_len: capLen,
            data_offset: pos + 16,
            link_type: 1,
            interface_id: 0,
            link: null,
            network: null,
            transport: null,
            app: null,
            flow: {
              flow_id: 1,
              direction: 'initiator_to_responder',
              tcp_retransmission: false,
              tcp_rst: false,
            },
            tls: null,
            diagnostics: [],
          });
          idx += 1;
          pos += 16 + capLen;
        }
        const payload = JSON.stringify({
          status: ABI_STATUS.OK,
          format: 'pcap',
          truncated: false,
          packet_count: packets.length,
          packets,
          sessions: [
            {
              flow_id: 1,
              proto: 6,
              initiator_ip: '10.0.0.1',
              initiator_port: 1000,
              responder_ip: '10.0.0.2',
              responder_port: 443,
              packet_count: packets.length,
              byte_count: packets.length * 8,
              fwd_packets: packets.length,
              fwd_bytes: packets.length * 8,
              rev_packets: 0,
              rev_bytes: 0,
              start_ts_ns: 0,
              end_ts_ns: 0,
              duration_ns: 0,
              anomalies: {
                retransmission: false,
                out_of_order: false,
                rst_abort: false,
                syn_only_scan: false,
              },
              tls: null,
            },
          ],
        });
        const { resPtr, resLen } = writeUtf8Result(mem, alloc, payload);
        return { status: ABI_STATUS.OK, resPtr, resLen };
      },
    });

    // Force 1 packet per chunk (24 header + 24 record = 48 bytes)
    const mergedPcap = dissectCaptureChunked(pcapAbi, pcapBuf, 48);
    expect(pcapActive.size).toBe(0);
    expect(mergedPcap.packets).toHaveLength(3);
    expect(mergedPcap.packets.map((p) => p.meta.index)).toEqual([0, 1, 2]);
    expect(mergedPcap.packets.map((p) => p.meta.dataOffset)).toEqual([40, 64, 88]);
    for (const pkt of mergedPcap.packets) {
      expect(pkt.bytes.buffer).toBe(pcapBuf.buffer);
    }
    expect(mergedPcap.packets[2]!.bytes).toEqual(pcapBuf.subarray(88, 96));
    // Each chunk's flow_id=1 must be remapped to distinct IDs 1, 2, 3
    expect(mergedPcap.sessions.map((s) => s.flow_id)).toEqual([1, 2, 3]);
    expect(mergedPcap.packets.map((p) => p.flow?.flow_id)).toEqual([1, 2, 3]);

    // PCAPNG chunking: SHB (28) + IDB (20) + 2 EPBs (32 each)
    const ngBuf = new Uint8Array(28 + 20 + 64);
    const ngView = new DataView(ngBuf.buffer);
    ngView.setUint32(0, 0x0a0d0d0a, false); // SHB
    ngView.setUint32(4, 28, true);
    ngView.setUint32(8, 0x1a2b3c4d, true);
    ngView.setUint32(24, 28, true);
    ngView.setUint32(28, 0x00000001, true); // IDB
    ngView.setUint32(32, 20, true);
    ngView.setUint32(44, 20, true);
    for (let i = 0; i < 2; i += 1) {
      const off = 48 + i * 32;
      ngView.setUint32(off, 0x00000006, true); // EPB
      ngView.setUint32(off + 4, 32, true);
      ngView.setUint32(off + 20, 4, true); // capLen
      ngBuf.fill(0xa0 + i, off + 24, off + 28);
      ngView.setUint32(off + 28, 32, true); // trailing len
    }

    const { exports: ngAbi } = createMockDissectAbi({
      onDissect: (mem, ptr, len, alloc) => {
        const chunk = new Uint8Array(mem.buffer, ptr, len);
        const cv = new DataView(chunk.buffer, chunk.byteOffset, chunk.byteLength);
        const packets = [];
        let pos = 48; // after SHB(28)+IDB(20)
        let idx = 0;
        while (pos < chunk.byteLength) {
          const bLen = cv.getUint32(pos + 4, true);
          packets.push({
            index: idx,
            ts_sec: 1700000000 + idx,
            ts_nsec: 0,
            cap_len: 4,
            orig_len: 4,
            data_offset: pos + 24,
            link_type: 1,
            interface_id: 0,
            link: null,
            network: null,
            transport: null,
            app: null,
            flow: null,
            tls: null,
            diagnostics: [],
          });
          idx += 1;
          pos += bLen;
        }
        const { resPtr, resLen } = writeUtf8Result(
          mem,
          alloc,
          JSON.stringify({
            status: ABI_STATUS.OK,
            format: 'pcapng',
            truncated: false,
            packet_count: packets.length,
            packets,
            sessions: [],
          }),
        );
        return { status: ABI_STATUS.OK, resPtr, resLen };
      },
    });

    const mergedNg = dissectCaptureChunked(ngAbi, ngBuf, 80);
    expect(mergedNg.index.format).toBe('pcapng');
    expect(mergedNg.packets).toHaveLength(2);
    expect(mergedNg.packets.map((p) => p.meta.dataOffset)).toEqual([72, 104]);
    expect(mergedNg.packets[0]!.bytes.buffer).toBe(ngBuf.buffer);
    expect(mergedNg.packets[1]!.bytes.buffer).toBe(ngBuf.buffer);

    // Multi-section PCAPNG: Section 1 (LE: SHB+IDB+EPB) + Section 2 (BE: SHB+IDB+EPB)
    const multiNgBuf = new Uint8Array(160);
    const multiView = new DataView(multiNgBuf.buffer);
    const writeSection = (
      offset: number,
      le: boolean,
      fillByte: number,
    ): void => {
      multiView.setUint32(offset, 0x0a0d0d0a, false); // SHB
      multiView.setUint32(offset + 4, 28, le);
      multiView.setUint32(offset + 8, 0x1a2b3c4d, le);
      multiView.setUint32(offset + 24, 28, le);
      multiView.setUint32(offset + 28, 0x00000001, le); // IDB
      multiView.setUint32(offset + 32, 20, le);
      multiView.setUint32(offset + 44, 20, le);
      const epb = offset + 48;
      multiView.setUint32(epb, 0x00000006, le); // EPB
      multiView.setUint32(epb + 4, 32, le);
      multiView.setUint32(epb + 20, 4, le);
      multiNgBuf.fill(fillByte, epb + 24, epb + 28);
      multiView.setUint32(epb + 28, 32, le);
    };
    writeSection(0, true, 0xb1);
    writeSection(80, false, 0xb2);

    const { exports: multiNgAbi } = createMockDissectAbi({
      onDissect: (mem, ptr, len, alloc) => {
        const chunk = new Uint8Array(mem.buffer, ptr, len);
        const cv = new DataView(chunk.buffer, chunk.byteOffset, chunk.byteLength);
        const le = cv.getUint32(8, true) === 0x1a2b3c4d;
        const packets = [];
        let pos = 48; // after SHB(28)+IDB(20)
        let idx = 0;
        while (pos < chunk.byteLength) {
          const bLen = cv.getUint32(pos + 4, le);
          packets.push({
            index: idx,
            ts_sec: 1700000000 + idx,
            ts_nsec: 0,
            cap_len: 4,
            orig_len: 4,
            data_offset: pos + 24,
            link_type: 1,
            interface_id: 0,
            link: null,
            network: null,
            transport: null,
            app: null,
            flow: null,
            tls: null,
            diagnostics: [],
          });
          idx += 1;
          pos += bLen;
        }
        const { resPtr, resLen } = writeUtf8Result(
          mem,
          alloc,
          JSON.stringify({
            status: ABI_STATUS.OK,
            format: 'pcapng',
            truncated: false,
            packet_count: packets.length,
            packets,
            sessions: [],
          }),
        );
        return { status: ABI_STATUS.OK, resPtr, resLen };
      },
    });

    const multiMergedNg = dissectCaptureChunked(multiNgAbi, multiNgBuf, 100);
    expect(multiMergedNg.packets).toHaveLength(2);
    expect(multiMergedNg.packets.map((p) => p.meta.dataOffset)).toEqual([
      72, 152,
    ]);
    expect(Array.from(multiMergedNg.packets[0]!.bytes)).toEqual([
      0xb1, 0xb1, 0xb1, 0xb1,
    ]);
    expect(Array.from(multiMergedNg.packets[1]!.bytes)).toEqual([
      0xb2, 0xb2, 0xb2, 0xb2,
    ]);
    expect(multiMergedNg.packets[0]!.bytes.buffer).toBe(multiNgBuf.buffer);
    expect(multiMergedNg.packets[1]!.bytes.buffer).toBe(multiNgBuf.buffer);

    // Malformed PCAPNG block length (< 12) throws CORRUPT_HEADER without looping
    const badNg = ngBuf.slice();
    new DataView(badNg.buffer).setUint32(48 + 4, 8, true);
    expect(() => dissectCaptureChunked(ngAbi, badNg, 80)).toThrowError(
      expect.objectContaining({ code: 'CORRUPT_HEADER' }),
    );

    // ALLOC_FAILED fallback in createWorkerMessageHandler
    let calls = 0;
    const { exports: fallbackAbi, active: fallbackActive } = createMockDissectAbi({
      onDissect: (mem, _ptr, _len, alloc) => {
        calls += 1;
        if (calls === 1) {
          const { resPtr, resLen } = writeUtf8Result(
            mem,
            alloc,
            JSON.stringify({ status: ABI_STATUS.ALLOC_FAILED }),
          );
          return { status: ABI_STATUS.ALLOC_FAILED, resPtr, resLen };
        }
        const { resPtr, resLen } = writeUtf8Result(
          mem,
          alloc,
          JSON.stringify({
            status: ABI_STATUS.OK,
            format: 'pcap',
            truncated: false,
            packet_count: 1,
            packets: [
              {
                index: 0,
                ts_sec: 1700000000,
                ts_nsec: 0,
                cap_len: 8,
                orig_len: 8,
                data_offset: 40,
                link_type: 1,
                interface_id: 0,
                link: null,
                network: null,
                transport: null,
                app: null,
                flow: null,
                tls: null,
                diagnostics: [],
              },
            ],
            sessions: [],
          }),
        );
        return { status: ABI_STATUS.OK, resPtr, resLen };
      },
    });
    const fallbackResponses: WorkerResponse[] = [];
    const fallbackHandler = createWorkerMessageHandler(
      async () => fallbackAbi,
      (msg) => fallbackResponses.push(msg),
    );
    await fallbackHandler({
      data: { id: 9, type: 'dissect', buffer: pcapBuf.slice().buffer },
    });
    expect(fallbackActive.size).toBe(0);
    expect(calls).toBeGreaterThanOrEqual(2);
    expect(fallbackResponses[0]).toMatchObject({ id: 9, ok: true });
  });
});

describe('buildDatasetFromDissectedCapture', () => {
  it('maps PQC postures accurately', () => {
    const base: DissectedPostureReport = {
      posture: 'PQC_PROTECTED',
      is_quic: false,
      negotiated_version: 'Tls13',
      selected_cipher_suite: 0x1301,
      client_offered_kems: [],
      server_selected_kem: null,
      client_offered_sigs: [],
      cert_pqc_sigs: [],
      has_pqc_kem_negotiated: true,
      has_pqc_signature: false,
      is_hybrid_kem: true,
      is_draft_kem: false,
      weak_reasons: [],
    };
    expect(mapPostureToTlsPostureValue(base)).toBe('hybrid');
    expect(mapPostureToTlsPostureValue({ ...base, is_hybrid_kem: false })).toBe(
      'pqc',
    );
    expect(
      mapPostureToTlsPostureValue({
        ...base,
        posture: 'PQC_OFFERED_CLASSICAL_SELECTED',
      }),
    ).toBe('classical');
    expect(
      mapPostureToTlsPostureValue({
        ...base,
        posture: 'CLASSICAL_HNDL_EXPOSED',
      }),
    ).toBe('classical');
    expect(
      mapPostureToTlsPostureValue({ ...base, posture: 'WEAK_OR_DEPRECATED' }),
    ).toBe('legacy');
  });

  it('produces rows, filter records, bounded DissectionNode trees, and directional SessionStreamData', () => {
    // 14 eth + 20 ipv4 + 20 tcp + 16 payload = 70 bytes
    const c2sFrame = new Uint8Array(70);
    c2sFrame.set(new TextEncoder().encode('GET / HTTP/1.1\r\n'), 54);
    const s2cFrame = new Uint8Array(66);
    s2cFrame.set(new TextEncoder().encode('HTTP/1.1 200'), 54);
    const synAckEmpty = new Uint8Array(54);
    const truncatedFrame = new Uint8Array(20); // shorter than L2+L3 headers to test clamping

    const tlsSummary = {
      transport: 'Tcp',
      ja4: {
        fingerprint: 't13d1516h2_8daaf6152771_e5627efa2ab1',
        ja4_a: 't13d1516h2',
        ja4_b: '8daaf6152771',
        ja4_c: 'e5627efa2ab1',
        ja4_b_raw: '',
        ja4_c_raw: '',
      },
      ja4s: null,
      posture: {
        posture: 'PQC_PROTECTED' as const,
        is_quic: false,
        negotiated_version: 'Tls13' as const,
        selected_cipher_suite: 0x1301,
        client_offered_kems: ['X25519MLKEM768'],
        server_selected_kem: 'X25519MLKEM768',
        client_offered_sigs: [],
        cert_pqc_sigs: [],
        has_pqc_kem_negotiated: true,
        has_pqc_signature: false,
        is_hybrid_kem: true,
        is_draft_kem: false,
        weak_reasons: [],
      },
      sni: 'pq.example.com',
      alpn: 'h2',
      tls_version: 'Tls13' as const,
      pqc_key_exchange: 'X25519MLKEM768',
      certificate_count: 1,
    };

    const capture: DissectedCapture = {
      index: { format: 'pcap', packetCount: 4, truncated: false, packets: [] },
      packets: [
        {
          meta: {
            index: 0,
            tsSec: 100,
            tsNsec: 0,
            capLen: 70,
            origLen: 70,
            dataOffset: 40,
            linkType: 1,
            interfaceId: 0,
          },
          bytes: c2sFrame,
          link: {
            kind: 'ethernet',
            src_mac: '02:00:00:00:00:01',
            dst_mac: '02:00:00:00:00:02',
            vlan_count: 0,
            outer_vlan: null,
            inner_vlan: null,
            ethertype: 0x0800,
            header_len: 14,
          },
          network: {
            Ipv4: {
              header_len: 20,
              dscp: 0,
              ecn: 0,
              total_len: 56,
              identification: 1,
              dont_fragment: true,
              more_fragments: false,
              fragment_offset: 0,
              ttl: 64,
              protocol: 6,
              src_ip: '10.0.0.1',
              dst_ip: '10.0.0.2',
              truncated: false,
              payload_len: 36,
            },
          },
          transport: {
            Tcp: {
              src_port: 50000,
              dst_port: 443,
              seq: 1,
              ack: 1,
              data_offset: 5,
              header_len: 20,
              flags: {
                cwr: false,
                ece: false,
                urg: false,
                ack: true,
                psh: true,
                rst: false,
                syn: false,
                fin: false,
                raw: 0x18,
              },
              window: 65535,
              options: {
                mss: null,
                wscale: null,
                sack_permitted: false,
                ts_val: null,
                ts_ecr: null,
                unknown_count: 0,
              },
              payload_len: 16,
            },
          },
          app: {
            Http1: {
              kind: 'request',
              method: 'GET',
              target: '/',
              version: 'HTTP/1.1',
              status_code: null,
              reason: null,
              headers: [],
              body_len: 0,
            },
          },
          flow: {
            flow_id: 42,
            direction: 'initiator_to_responder',
            tcp_retransmission: false,
            tcp_rst: false,
          },
          tls: tlsSummary,
          diagnostics: [],
        },
        {
          meta: {
            index: 1,
            tsSec: 101,
            tsNsec: 0,
            capLen: 66,
            origLen: 66,
            dataOffset: 126,
            linkType: 1,
            interfaceId: 0,
          },
          bytes: s2cFrame,
          link: {
            kind: 'ethernet',
            src_mac: '02:00:00:00:00:02',
            dst_mac: '02:00:00:00:00:01',
            vlan_count: 0,
            outer_vlan: null,
            inner_vlan: null,
            ethertype: 0x0800,
            header_len: 14,
          },
          network: {
            Ipv4: {
              header_len: 20,
              dscp: 0,
              ecn: 0,
              total_len: 52,
              identification: 2,
              dont_fragment: true,
              more_fragments: false,
              fragment_offset: 0,
              ttl: 64,
              protocol: 6,
              src_ip: '10.0.0.2',
              dst_ip: '10.0.0.1',
              truncated: false,
              payload_len: 32,
            },
          },
          transport: {
            Tcp: {
              src_port: 443,
              dst_port: 50000,
              seq: 1,
              ack: 17,
              data_offset: 5,
              header_len: 20,
              flags: {
                cwr: false,
                ece: false,
                urg: false,
                ack: true,
                psh: false,
                rst: true,
                syn: false,
                fin: false,
                raw: 0x14,
              },
              window: 65535,
              options: {
                mss: null,
                wscale: null,
                sack_permitted: false,
                ts_val: null,
                ts_ecr: null,
                unknown_count: 0,
              },
              payload_len: 12,
            },
          },
          app: null,
          flow: {
            flow_id: 42,
            direction: 'responder_to_initiator',
            tcp_retransmission: true,
            tcp_rst: true,
          },
          tls: null,
          diagnostics: [],
        },
        {
          meta: {
            index: 2,
            tsSec: 102,
            tsNsec: 0,
            capLen: 54,
            origLen: 54,
            dataOffset: 208,
            linkType: 1,
            interfaceId: 0,
          },
          bytes: synAckEmpty,
          link: {
            kind: 'ethernet',
            src_mac: '02:00:00:00:00:01',
            dst_mac: '02:00:00:00:00:02',
            vlan_count: 0,
            outer_vlan: null,
            inner_vlan: null,
            ethertype: 0x0800,
            header_len: 14,
          },
          network: {
            Ipv4: {
              header_len: 20,
              dscp: 0,
              ecn: 0,
              total_len: 40,
              identification: 3,
              dont_fragment: true,
              more_fragments: false,
              fragment_offset: 0,
              ttl: 64,
              protocol: 17,
              src_ip: '10.0.0.1',
              dst_ip: '8.8.8.8',
              truncated: false,
              payload_len: 20,
            },
          },
          transport: {
            Udp: {
              src_port: 53000,
              dst_port: 53,
              length: 20,
              checksum: 0,
              header_len: 8,
              payload_len: 12,
            },
          },
          app: {
            Dns: {
              id: 0x1234,
              qr: true,
              opcode: 0,
              aa: false,
              tc: false,
              rd: true,
              ra: true,
              rcode: 3,
              qdcount: 1,
              ancount: 0,
              questions: [{ qname: 'missing.example.com', qtype: 1, qclass: 1 }],
              answers: [],
              anomalies: {
                nxdomain: true,
                tunnelling_suspected: false,
                max_label_len: 7,
                max_label_entropy_x100: 250,
              },
            },
          },
          flow: null,
          tls: null,
          diagnostics: [],
        },
        {
          meta: {
            index: 3,
            tsSec: 103,
            tsNsec: 0,
            capLen: 20,
            origLen: 20,
            dataOffset: 278,
            linkType: 1,
            interfaceId: 0,
          },
          bytes: truncatedFrame,
          link: {
            kind: 'ethernet',
            src_mac: '02:00:00:00:00:01',
            dst_mac: '02:00:00:00:00:02',
            vlan_count: 0,
            outer_vlan: null,
            inner_vlan: null,
            ethertype: 0x0800,
            header_len: 14,
          },
          network: {
            Ipv4: {
              header_len: 20,
              dscp: 0,
              ecn: 0,
              total_len: 20,
              identification: 4,
              dont_fragment: false,
              more_fragments: false,
              fragment_offset: 0,
              ttl: 64,
              protocol: 6,
              src_ip: '10.0.0.1',
              dst_ip: '10.0.0.2',
              truncated: true,
              payload_len: 0,
            },
          },
          transport: null,
          app: null,
          flow: null,
          tls: null,
          diagnostics: [
            { layer: 'network', kind: 'truncated', message: 'short IPv4' },
          ],
        },
      ],
      sessions: [
        {
          flow_id: 42,
          proto: 6,
          initiator_ip: '10.0.0.1',
          initiator_port: 50000,
          responder_ip: '10.0.0.2',
          responder_port: 443,
          packet_count: 2,
          byte_count: 136,
          fwd_packets: 1,
          fwd_bytes: 70,
          rev_packets: 1,
          rev_bytes: 66,
          start_ts_ns: 100_000_000_000,
          end_ts_ns: 101_000_000_000,
          duration_ns: 1_000_000_000,
          anomalies: {
            retransmission: true,
            out_of_order: false,
            rst_abort: true,
            syn_only_scan: false,
          },
          tls: tlsSummary,
        },
      ],
    };

    const dataset = buildDatasetFromDissectedCapture(capture);
    expect(dataset.packets).toHaveLength(4);
    expect(dataset.streams).toHaveLength(1);

    const p0 = dataset.packets[0]!;
    expect(p0.row).toMatchObject({
      index: 0,
      srcIp: '10.0.0.1',
      dstIp: '10.0.0.2',
      srcPort: 50000,
      dstPort: 443,
      protocol: 'HTTP',
      length: 70,
      tlsPosture: 'hybrid',
    });
    expect(p0.filterRecord).toMatchObject({
      session: '42',
      ipSrc: '10.0.0.1',
      ipDst: '10.0.0.2',
      proto: 'http',
      srcPort: 50000,
      dstPort: 443,
      tcpFlagsRst: false,
      tcpRetransmit: false,
      tlsVersion: 'TLS 1.3',
      tlsPqc: true,
      tlsPosture: 'hybrid',
      tlsSni: 'pq.example.com',
      tlsJa4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
    });

    const p1 = dataset.packets[1]!;
    expect(p1.filterRecord.tcpFlagsRst).toBe(true);
    expect(p1.filterRecord.tcpRetransmit).toBe(true);

    const p2 = dataset.packets[2]!;
    expect(p2.row.protocol).toBe('DNS');
    expect(p2.filterRecord.dnsQname).toBe('missing.example.com');
    expect(p2.filterRecord.dnsRcode).toBe('NXDOMAIN');

    // Verify display filter evaluation against generated FilterableRecords
    const pqcFilter = compileFilter('tls.pqc && tls.posture == hybrid');
    expect(pqcFilter.ok).toBe(true);
    expect(pqcFilter.predicate(p0.filterRecord)).toBe(true);
    expect(pqcFilter.predicate(p2.filterRecord)).toBe(false);

    const dnsFilter = compileFilter('dns.rcode == NXDOMAIN');
    expect(dnsFilter.ok).toBe(true);
    expect(dnsFilter.predicate(p2.filterRecord)).toBe(true);

    // Verify DissectionNode byte-range invariants across all packets (including truncated)
    for (const pkt of dataset.packets) {
      assertNodeByteRanges(pkt.dissection, pkt.bytes.byteLength);
    }

    // Verify SessionStreamData reconstruction
    const stream = dataset.streams[0]!;
    expect(stream.sessionId).toBe('42');
    expect(stream.clientEndpoint).toBe('10.0.0.1:50000');
    expect(stream.serverEndpoint).toBe('10.0.0.2:443');
    expect(stream.protocol).toBe('TLS');
    expect(stream.tls?.posture).toBe('hybrid');
    expect(stream.tls?.pqcKeyExchange).toBe('X25519MLKEM768');
    expect(stream.turns).toHaveLength(2);
    expect(stream.turns[0]!.direction).toBe('c2s');
    expect(stream.turns[0]!.payload).toEqual(c2sFrame.slice(54));
    expect(stream.turns[1]!.direction).toBe('s2c');
    expect(stream.turns[1]!.payload).toEqual(s2cFrame.slice(54));
  });

  it('normalizes Blood @derive(std.Json) tuple-enum wire shapes into canonical DissectedCapture', () => {
    const frameBytes = new Uint8Array(72);
    const jsonPayload = JSON.stringify({
      status: ABI_STATUS.OK,
      format: 'pcapng',
      truncated: false,
      packet_count: 2,
      packets: [
        {
          index: 0,
          ts_sec: 1700000000,
          ts_nsec: 1000,
          cap_len: 72,
          orig_len: 72,
          data_offset: 0,
          link_type: 1,
          interface_id: 0,
          link: {
            kind: 'ethernet',
            src_mac: '02:00:00:00:00:01',
            dst_mac: '02:00:00:00:00:02',
            vlan_count: 0,
            outer_vlan: null,
            inner_vlan: null,
            ethertype: 2048,
            header_len: 14,
          },
          network: {
            Ipv4: {
              '0': {
                header_len: 20,
                dscp: 0,
                ecn: 0,
                total_len: 58,
                identification: 1,
                dont_fragment: true,
                more_fragments: false,
                fragment_offset: 0,
                ttl: 64,
                protocol: 6,
                src_ip: '10.24.8.15',
                dst_ip: '104.16.132.229',
                truncated: false,
                payload_len: 38,
              },
            },
          },
          transport: {
            Tcp: {
              '0': {
                src_port: 54100,
                dst_port: 443,
                seq: 100,
                ack: 1,
                data_offset: 5,
                header_len: 20,
                flags: {
                  cwr: false,
                  ece: false,
                  urg: false,
                  ack: true,
                  psh: false,
                  rst: false,
                  syn: true,
                  fin: false,
                  raw: 18,
                },
                window: 65535,
                options: {
                  mss: null,
                  wscale: null,
                  sack_permitted: false,
                  ts_val: null,
                  ts_ecr: null,
                  unknown_count: 0,
                },
                payload_len: 18,
              },
            },
          },
          app: {
            Http1: {
              '0': {
                kind: 'request',
                method: 'GET',
                target: '/pqc',
                version: 'HTTP/1.1',
                status_code: null,
                reason: null,
                headers: [],
                body_len: 0,
              },
            },
          },
          flow: {
            flow_id: 99,
            direction: 'initiator_to_responder',
            tcp_retransmission: false,
            tcp_rst: false,
          },
          tls: {
            transport: 'Tcp',
            ja4: null,
            ja4s: null,
            posture: {
              posture: 'PQC_PROTECTED',
              is_quic: false,
              negotiated_version: { Unknown: { '0': 0x0304 } },
              selected_cipher_suite: 4865,
              client_offered_kems: ['X25519MLKEM768'],
              server_selected_kem: 'X25519MLKEM768',
              client_offered_sigs: [],
              cert_pqc_sigs: [],
              has_pqc_kem_negotiated: true,
              has_pqc_signature: false,
              is_hybrid_kem: true,
              is_draft_kem: false,
              weak_reasons: [],
            },
            sni: 'pqc.example',
            alpn: 'h2',
            tls_version: { Unknown: { '0': 0x0304 } },
            pqc_key_exchange: 'X25519MLKEM768',
            certificate_count: 0,
          },
          diagnostics: [],
        },
        {
          index: 1,
          ts_sec: 1700000001,
          ts_nsec: 0,
          cap_len: 72,
          orig_len: 72,
          data_offset: 0,
          link_type: 1,
          interface_id: 0,
          link: null,
          network: null,
          transport: {
            Udp: {
              '0': {
                src_port: 53000,
                dst_port: 53,
                length: 40,
                checksum: 1,
                header_len: 8,
                payload_len: 32,
              },
            },
          },
          app: {
            Dns: {
              '0': {
                id: 0x1234,
                qr: false,
                opcode: 0,
                aa: false,
                tc: false,
                rd: true,
                ra: false,
                rcode: 0,
                qdcount: 1,
                ancount: 0,
                questions: [{ qname: 'example.test', qtype: 1, qclass: 1 }],
                answers: [],
                anomalies: {
                  nxdomain: false,
                  tunnelling_suspected: false,
                  max_label_len: 7,
                  max_label_entropy_x100: 0,
                },
              },
            },
          },
          flow: null,
          tls: null,
          diagnostics: [],
        },
      ],
      sessions: [
        {
          flow_id: 99,
          proto: 6,
          initiator_ip: '10.24.8.15',
          initiator_port: 54100,
          responder_ip: '104.16.132.229',
          responder_port: 443,
          packet_count: 1,
          byte_count: 72,
          fwd_packets: 1,
          fwd_bytes: 72,
          rev_packets: 0,
          rev_bytes: 0,
          start_ts_ns: 1700000000000001000,
          end_ts_ns: 1700000000000001000,
          duration_ns: 0,
          anomalies: {
            retransmission: false,
            out_of_order: false,
            rst_abort: false,
            syn_only_scan: false,
          },
          tls: {
            transport: 'Quic',
            ja4: null,
            ja4s: null,
            posture: {
              posture: 'PQC_PROTECTED',
              is_quic: true,
              negotiated_version: 'Tls13',
              selected_cipher_suite: 4865,
              client_offered_kems: [],
              server_selected_kem: 'X25519MLKEM768',
              client_offered_sigs: [],
              cert_pqc_sigs: [],
              has_pqc_kem_negotiated: true,
              has_pqc_signature: false,
              is_hybrid_kem: true,
              is_draft_kem: false,
              weak_reasons: [],
            },
            sni: 'quic.example',
            alpn: 'h3',
            tls_version: 'Tls13',
            pqc_key_exchange: 'X25519MLKEM768',
            certificate_count: 0,
          },
        },
      ],
    });

    const { exports } = createMockDissectAbi({
      onDissect: (mem, _ptr, _len, alloc) => {
        const { resPtr, resLen } = writeUtf8Result(mem, alloc, jsonPayload);
        return { status: ABI_STATUS.OK, resPtr, resLen };
      },
    });

    const dissected = dissectCaptureWithAbi(exports, frameBytes);
    expect(dissected.packets[0]!.network).toHaveProperty('Ipv4');
    expect(dissected.packets[0]!.transport).toHaveProperty('Tcp');
    expect(dissected.packets[0]!.tls?.tls_version).toEqual({ Unknown: 0x0304 });
    expect(dissected.packets[1]!.app).toHaveProperty('Dns');

    const dataset = buildDatasetFromDissectedCapture(dissected);
    expect(dataset.packets[0]!.row.srcIp).toBe('10.24.8.15');
    expect(dataset.packets[0]!.row.srcPort).toBe(54100);
    expect(dataset.packets[0]!.row.tlsPosture).toBe('hybrid');
    expect(dataset.packets[0]!.filterRecord.tlsVersion).toBe('0x0304');
    expect(dataset.packets[1]!.row.protocol).toBe('DNS');
    expect(dataset.streams[0]!.protocol).toBe('QUIC');
  });

  it('handles missing or partial optional L3/L4/L7/TLS fields (including omitted tcp.flags) without throwing', () => {
    const partialCapture = {
      index: {
        format: 'pcap',
        packetCount: 3,
        truncated: false,
        packets: [],
      },
      packets: [
        {
          meta: {
            index: 0,
            tsSec: 1700000000,
            tsNsec: 0,
            capLen: 54,
            origLen: 54,
            dataOffset: 0,
            linkType: 1,
            interfaceId: 0,
          },
          bytes: new Uint8Array(54),
          link: { kind: 'ethernet', src_mac: null, dst_mac: null, vlan_count: 0, outer_vlan: null, inner_vlan: null, ethertype: 2048, header_len: 14 },
          network: { Ipv4: { src_ip: '10.0.0.1', dst_ip: '10.0.0.2', header_len: 20, ttl: 64, protocol: 6 } },
          transport: { Tcp: { src_port: 1234, dst_port: 443, seq: 1, ack: 0, header_len: 20, payload_len: 0 } },
          app: null,
          flow: null,
          tls: { transport: 'Tcp', ja4: null, ja4s: null, posture: undefined, sni: null, alpn: null, tls_version: null, pqc_key_exchange: null, certificate_count: 0 },
          diagnostics: [],
        },
        {
          meta: {
            index: 1,
            tsSec: 1700000001,
            tsNsec: 0,
            capLen: 42,
            origLen: 42,
            dataOffset: 0,
            linkType: 1,
            interfaceId: 0,
          },
          bytes: new Uint8Array(42),
          link: null,
          network: null,
          transport: { Udp: { src_port: 5000, dst_port: 53, header_len: 8, payload_len: 10 } },
          app: { Dns: { id: 1, qr: false, rcode: 0 } },
          flow: null,
          tls: null,
          diagnostics: [],
        },
        {
          meta: {
            index: 2,
            tsSec: 1700000002,
            tsNsec: 0,
            capLen: 10,
            origLen: 10,
            dataOffset: 0,
            linkType: 1,
            interfaceId: 0,
          },
          bytes: new Uint8Array(10),
          link: null,
          network: null,
          transport: null,
          app: 'Http2Preface',
          flow: null,
          tls: null,
          diagnostics: [],
        },
      ],
      sessions: [
        {
          flow_id: 7,
          proto: 6,
          initiator_ip: '10.0.0.1',
          initiator_port: 1234,
          responder_ip: '10.0.0.2',
          responder_port: 443,
          packet_count: 1,
          byte_count: 54,
          fwd_packets: 1,
          fwd_bytes: 54,
          rev_packets: 0,
          rev_bytes: 0,
          start_ts_ns: 0,
          end_ts_ns: 0,
          duration_ns: 0,
          anomalies: { retransmission: false, out_of_order: false, rst_abort: false, syn_only_scan: false },
          tls: { transport: 'Tcp', ja4: null, ja4s: null, posture: undefined, sni: null, alpn: null, tls_version: null, pqc_key_exchange: null, certificate_count: 0 },
        },
      ],
    } as unknown as DissectedCapture;

    const dataset = buildDatasetFromDissectedCapture(partialCapture);
    expect(dataset.packets).toHaveLength(3);
    expect(dataset.packets[0]!.row.protocol).toBe('TLS');
    expect(dataset.packets[1]!.row.protocol).toBe('DNS');
    expect(dataset.packets[1]!.row.info).toContain('<unknown>');
    expect(dataset.packets[2]!.row.protocol).toBe('HTTP');
    for (const pkt of dataset.packets) {
      const desc = Object.getOwnPropertyDescriptor(pkt, 'dissection');
      expect(typeof desc?.get).toBe('function');
      const first = pkt.dissection;
      const second = pkt.dissection;
      expect(first).toBe(second);
      assertNodeByteRanges(first, pkt.bytes.byteLength);
    }
  });
});
