import {
  ABI_STATUS,
  type CaptureFormat,
  type CaptureIndex,
  type DissectedApp,
  type DissectedCapture,
  type DissectedDiagnostic,
  type DissectedJa4Fingerprint,
  type DissectedJa4sFingerprint,
  type DissectedLink,
  type DissectedNetwork,
  type DissectedPacket,
  type DissectedPacketFlow,
  type DissectedPostureReport,
  type DissectedQuantumPosture,
  type DissectedSession,
  type DissectedTcpAnomalies,
  type DissectedTlsSummary,
  type DissectedTlsVersion,
  type DissectedTransport,
  type PacketMeta,
  type SerializedError,
  type WasmErrorCode,
} from './types.ts';

export const ABI_HEADER_LEN = 16;
export const ABI_RECORD_LEN = 36;
const FLAG_TRUNCATED = 1;
const utf8Decoder = new TextDecoder('utf-8', { fatal: true });

export interface WasmAbiExports {
  readonly memory: WebAssembly.Memory;
  alloc(len: number): number;
  dealloc(ptr: number, len: number): void;
  parse_capture(ptr: number, len: number): number;
  dissect_capture?: (ptr: number, len: number) => number;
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

function invokeCaptureAbi(
  exports: WasmAbiExports,
  input: Uint8Array,
  invoke: (ptr: number, len: number) => number,
  missingResultMessage: string,
): Uint8Array | null {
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

    const status = invoke(inPtr, len);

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
          return copy;
        }
        if (status !== ABI_STATUS.OK) {
          throw statusToError(status);
        }
        throw new WasmAbiError('INVALID_RESULT_BUFFER', missingResultMessage);
      } finally {
        if (resPtr > 0 && resLen > 0) {
          exports.dealloc(resPtr, resLen);
        }
      }
    }

    if (status !== ABI_STATUS.OK) {
      throw statusToError(status);
    }

    return null;
  } finally {
    exports.dealloc(inPtr, len);
  }
}

/**
 * Copies `input` into WASM linear memory, invokes `parse_capture`, decodes the
 * result buffer, and deterministically `dealloc`s all allocations in `finally`.
 */
export function parseCaptureWithAbi(
  exports: WasmAbiExports,
  input: Uint8Array,
): CaptureIndex {
  const copy = invokeCaptureAbi(
    exports,
    input,
    (ptr, len) => exports.parse_capture(ptr, len),
    'WASM parse_capture succeeded without publishing a result buffer',
  );
  if (!copy) {
    return {
      format: 'unknown',
      packetCount: 0,
      truncated: false,
      packets: [],
    };
  }
  return decodeCaptureResult(copy);
}

interface RawDissectPacketJson {
  readonly index: number;
  readonly ts_sec: number;
  readonly ts_nsec: number;
  readonly cap_len: number;
  readonly orig_len: number;
  readonly data_offset: number;
  readonly link_type: number;
  readonly interface_id: number;
  readonly link: DissectedLink | null;
  readonly network: unknown;
  readonly transport: unknown;
  readonly app: unknown;
  readonly flow: DissectedPacketFlow | null;
  readonly tls: unknown;
  readonly diagnostics: readonly DissectedDiagnostic[];
}

interface RawDissectResultJson {
  readonly status: number;
  readonly format: string;
  readonly truncated: boolean;
  readonly packet_count: number;
  readonly packets: readonly RawDissectPacketJson[];
  readonly sessions: readonly unknown[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Unwraps Blood `@derive(std.Json)` enum variants:
 * - unit variants (`"Http2Preface"`, `"Tls13"`) -> `{ tag, value: undefined }`
 * - tuple variants (`{ "Ipv4": { "0": { ... } } }`) -> `{ tag: "Ipv4", value: { ... } }`
 * - canonical tagged objects (`{ "Ipv4": { ... } }`) -> `{ tag: "Ipv4", value: { ... } }`
 */
function unwrapEnumVariant(
  raw: unknown,
): { readonly tag: string; readonly value: unknown } | null {
  if (raw === null || raw === undefined || raw === 'None') {
    return null;
  }
  if (typeof raw === 'string') {
    return { tag: raw, value: undefined };
  }
  if (!isRecord(raw)) {
    return null;
  }
  const keys = Object.keys(raw);
  if (keys.length === 0) {
    return null;
  }
  const tag = keys[0]!;
  if (tag === 'None') {
    return null;
  }
  const inner = raw[tag];
  if (isRecord(inner) && '0' in inner) {
    return { tag, value: inner['0'] };
  }
  return { tag, value: inner };
}

function normalizeUnitEnum(raw: unknown): string | null {
  const variant = unwrapEnumVariant(raw);
  return variant ? variant.tag : null;
}

function normalizeNetwork(raw: unknown): DissectedNetwork | null {
  const variant = unwrapEnumVariant(raw);
  if (!variant || !isRecord(variant.value)) {
    return null;
  }
  switch (variant.tag) {
    case 'Arp':
      return { Arp: variant.value } as unknown as DissectedNetwork;
    case 'Ipv4':
      return { Ipv4: variant.value } as unknown as DissectedNetwork;
    case 'Ipv6':
      return { Ipv6: variant.value } as unknown as DissectedNetwork;
    default:
      return null;
  }
}

function normalizeTransport(raw: unknown): DissectedTransport | null {
  const variant = unwrapEnumVariant(raw);
  if (!variant || !isRecord(variant.value)) {
    return null;
  }
  switch (variant.tag) {
    case 'Tcp':
      return { Tcp: variant.value } as unknown as DissectedTransport;
    case 'Udp':
      return { Udp: variant.value } as unknown as DissectedTransport;
    case 'Icmp':
      return { Icmp: variant.value } as unknown as DissectedTransport;
    default:
      return null;
  }
}

function normalizeApp(raw: unknown): DissectedApp | null {
  const variant = unwrapEnumVariant(raw);
  if (!variant) {
    return null;
  }
  if (variant.tag === 'Http2Preface') {
    return 'Http2Preface';
  }
  if (!isRecord(variant.value)) {
    return null;
  }
  switch (variant.tag) {
    case 'Dns':
      return { Dns: variant.value } as unknown as DissectedApp;
    case 'Http1':
      return { Http1: variant.value } as unknown as DissectedApp;
    case 'Quic':
      return { Quic: variant.value } as unknown as DissectedApp;
    default:
      return null;
  }
}

function normalizeTlsVersion(raw: unknown): DissectedTlsVersion | null {
  const variant = unwrapEnumVariant(raw);
  if (!variant) {
    return null;
  }
  if (variant.tag === 'Unknown') {
    const code =
      typeof variant.value === 'number'
        ? variant.value
        : Number(variant.value);
    return Number.isFinite(code) ? { Unknown: code } : null;
  }
  return variant.tag;
}

function normalizeStringArray(raw: unknown): readonly string[] {
  if (!Array.isArray(raw)) {
    return [];
  }
  return raw
    .map((item) => (typeof item === 'string' ? item : normalizeUnitEnum(item)))
    .filter((item): item is string => item !== null);
}

function normalizePostureReport(raw: unknown): DissectedPostureReport {
  if (!isRecord(raw)) {
    return {
      posture: 'CLASSICAL_HNDL_EXPOSED',
      is_quic: false,
      negotiated_version: null,
      selected_cipher_suite: null,
      client_offered_kems: [],
      server_selected_kem: null,
      client_offered_sigs: [],
      cert_pqc_sigs: [],
      has_pqc_kem_negotiated: false,
      has_pqc_signature: false,
      is_hybrid_kem: false,
      is_draft_kem: false,
      weak_reasons: [],
    };
  }
  const postureTag =
    (normalizeUnitEnum(raw.posture) as DissectedQuantumPosture | null) ??
    'CLASSICAL_HNDL_EXPOSED';
  return {
    posture: postureTag,
    is_quic: Boolean(raw.is_quic),
    negotiated_version: normalizeTlsVersion(raw.negotiated_version),
    selected_cipher_suite:
      typeof raw.selected_cipher_suite === 'number'
        ? raw.selected_cipher_suite
        : null,
    client_offered_kems: normalizeStringArray(raw.client_offered_kems),
    server_selected_kem:
      typeof raw.server_selected_kem === 'string'
        ? raw.server_selected_kem
        : normalizeUnitEnum(raw.server_selected_kem),
    client_offered_sigs: normalizeStringArray(raw.client_offered_sigs),
    cert_pqc_sigs: normalizeStringArray(raw.cert_pqc_sigs),
    has_pqc_kem_negotiated: Boolean(raw.has_pqc_kem_negotiated),
    has_pqc_signature: Boolean(raw.has_pqc_signature),
    is_hybrid_kem: Boolean(raw.is_hybrid_kem),
    is_draft_kem: Boolean(raw.is_draft_kem),
    weak_reasons: normalizeStringArray(raw.weak_reasons),
  };
}

function normalizeTlsSummary(raw: unknown): DissectedTlsSummary | null {
  if (!isRecord(raw)) {
    return null;
  }
  return {
    transport: normalizeUnitEnum(raw.transport) ?? 'Tcp',
    ja4: isRecord(raw.ja4)
      ? (raw.ja4 as unknown as DissectedJa4Fingerprint)
      : null,
    ja4s: isRecord(raw.ja4s)
      ? (raw.ja4s as unknown as DissectedJa4sFingerprint)
      : null,
    posture: normalizePostureReport(raw.posture),
    sni: typeof raw.sni === 'string' ? raw.sni : null,
    alpn: typeof raw.alpn === 'string' ? raw.alpn : null,
    tls_version: normalizeTlsVersion(raw.tls_version),
    pqc_key_exchange: normalizeUnitEnum(raw.pqc_key_exchange),
    certificate_count:
      typeof raw.certificate_count === 'number' ? raw.certificate_count : 0,
  };
}

function normalizeSession(raw: unknown): DissectedSession | null {
  if (!isRecord(raw)) {
    return null;
  }
  const anomaliesRaw = isRecord(raw.anomalies) ? raw.anomalies : {};
  const anomalies: DissectedTcpAnomalies = {
    retransmission: Boolean(anomaliesRaw.retransmission),
    out_of_order: Boolean(anomaliesRaw.out_of_order),
    rst_abort: Boolean(anomaliesRaw.rst_abort),
    syn_only_scan: Boolean(anomaliesRaw.syn_only_scan),
  };
  return {
    flow_id: Number(raw.flow_id ?? 0),
    proto: Number(raw.proto ?? 0),
    initiator_ip: typeof raw.initiator_ip === 'string' ? raw.initiator_ip : '',
    initiator_port: Number(raw.initiator_port ?? 0),
    responder_ip: typeof raw.responder_ip === 'string' ? raw.responder_ip : '',
    responder_port: Number(raw.responder_port ?? 0),
    packet_count: Number(raw.packet_count ?? 0),
    byte_count: Number(raw.byte_count ?? 0),
    fwd_packets: Number(raw.fwd_packets ?? 0),
    fwd_bytes: Number(raw.fwd_bytes ?? 0),
    rev_packets: Number(raw.rev_packets ?? 0),
    rev_bytes: Number(raw.rev_bytes ?? 0),
    start_ts_ns: Number(raw.start_ts_ns ?? 0),
    end_ts_ns: Number(raw.end_ts_ns ?? 0),
    duration_ns: Number(raw.duration_ns ?? 0),
    anomalies,
    tls: normalizeTlsSummary(raw.tls),
  };
}

function normalizeCaptureFormat(format: unknown): CaptureFormat {
  if (format === 'pcap' || format === 'pcapng') {
    return format;
  }
  return 'unknown';
}

/** Returns a bounds-clamped zero-copy frame slice, or an empty view for non-finite bounds. */
export function sliceFrameBytes(
  input: Uint8Array,
  dataOffset: number,
  capLen: number,
): Uint8Array {
  if (!Number.isFinite(dataOffset) || !Number.isFinite(capLen)) {
    return new Uint8Array(0);
  }
  const start = Math.max(0, Math.min(input.byteLength, Math.trunc(dataOffset)));
  const safeCapLen = Math.max(0, Math.trunc(capLen));
  const end = Math.max(start, Math.min(input.byteLength, start + safeCapLen));
  return input.subarray(start, end);
}

function decodeDissectResult(
  bytes: Uint8Array,
  input: Uint8Array,
): DissectedCapture {
  let jsonText: string;
  try {
    jsonText = utf8Decoder.decode(bytes);
  } catch {
    throw new WasmAbiError(
      'INVALID_RESULT_BUFFER',
      'Dissect result buffer is not valid UTF-8',
    );
  }

  let parsed: RawDissectResultJson;
  try {
    parsed = JSON.parse(jsonText) as RawDissectResultJson;
  } catch {
    throw new WasmAbiError(
      'INVALID_RESULT_BUFFER',
      'Dissect result buffer is not valid JSON',
    );
  }

  if (typeof parsed !== 'object' || parsed === null) {
    throw new WasmAbiError(
      'INVALID_RESULT_BUFFER',
      'Dissect result JSON must be an object',
    );
  }

  if (parsed.status !== ABI_STATUS.OK) {
    if (typeof parsed.status === 'number') {
      throw statusToError(parsed.status);
    }
    throw new WasmAbiError(
      'INVALID_RESULT_BUFFER',
      'Dissect result JSON missing numeric status',
    );
  }

  if (!Array.isArray(parsed.packets) || !Array.isArray(parsed.sessions)) {
    throw new WasmAbiError(
      'INVALID_RESULT_BUFFER',
      'Dissect result JSON missing packets or sessions array',
    );
  }

  const packetMetas: PacketMeta[] = new Array(parsed.packets.length);
  const packets: DissectedPacket[] = new Array(parsed.packets.length);

  for (let i = 0; i < parsed.packets.length; i += 1) {
    const raw = parsed.packets[i]!;
    const meta: PacketMeta = {
      index: raw.index,
      tsSec: raw.ts_sec,
      tsNsec: raw.ts_nsec,
      capLen: raw.cap_len,
      origLen: raw.orig_len,
      dataOffset: raw.data_offset,
      linkType: raw.link_type,
      interfaceId: raw.interface_id,
    };
    packetMetas[i] = meta;
    packets[i] = {
      meta,
      bytes: sliceFrameBytes(input, raw.data_offset, raw.cap_len),
      link: raw.link ?? null,
      network: normalizeNetwork(raw.network),
      transport: normalizeTransport(raw.transport),
      app: normalizeApp(raw.app),
      flow: raw.flow ?? null,
      tls: normalizeTlsSummary(raw.tls),
      diagnostics: Array.isArray(raw.diagnostics) ? raw.diagnostics : [],
    };
  }

  const sessions: DissectedSession[] = [];
  for (const rawSess of parsed.sessions) {
    const normalized = normalizeSession(rawSess);
    if (normalized) {
      sessions.push(normalized);
    }
  }

  const index: CaptureIndex = {
    format: normalizeCaptureFormat(parsed.format),
    packetCount:
      typeof parsed.packet_count === 'number'
        ? parsed.packet_count
        : packets.length,
    truncated: Boolean(parsed.truncated),
    packets: packetMetas,
  };

  return {
    index,
    packets,
    sessions,
  };
}

/**
 * Copies `input` into WASM linear memory, invokes `dissect_capture`, decodes
 * the UTF-8 JSON result buffer, slices per-packet frame bytes, and
 * deterministically `dealloc`s both input and result buffers in `finally`.
 */
export function dissectCaptureWithAbi(
  exports: WasmAbiExports,
  input: Uint8Array,
): DissectedCapture {
  const dissectFn = exports.dissect_capture;
  if (typeof dissectFn !== 'function') {
    throw new WasmAbiError(
      'INCOMPATIBLE_ABI',
      'WASM module missing required export: dissect_capture',
    );
  }

  const copy = invokeCaptureAbi(
    exports,
    input,
    (ptr, len) => dissectFn(ptr, len),
    'WASM dissect_capture succeeded without publishing a result buffer',
  );
  if (!copy) {
    throw new WasmAbiError(
      'INVALID_RESULT_BUFFER',
      'WASM dissect_capture requires result_ptr and result_len exports',
    );
  }
  return decodeDissectResult(copy, input);
}
