export type CaptureFormat = 'unknown' | 'pcap' | 'pcapng';

export const ABI_STATUS = {
  OK: 0,
  NULL_OR_EMPTY: 1,
  TOO_SHORT: 2,
  INVALID_MAGIC: 3,
  UNSUPPORTED_VERSION: 4,
  INVALID_TIMESTAMP: 5,
  CORRUPT_HEADER: 6,
  ALLOC_FAILED: 7,
  OUT_OF_BOUNDS: 8,
} as const;

export type WasmErrorCode =
  | 'MODULE_UNAVAILABLE'
  | 'INCOMPATIBLE_ABI'
  | 'NULL_OR_EMPTY'
  | 'TOO_SHORT'
  | 'INVALID_MAGIC'
  | 'UNSUPPORTED_VERSION'
  | 'INVALID_TIMESTAMP'
  | 'CORRUPT_HEADER'
  | 'ALLOC_FAILED'
  | 'OUT_OF_BOUNDS'
  | 'INVALID_RESULT_BUFFER'
  | 'WORKER_ERROR'
  | 'WORKER_TERMINATED';

export interface SerializedError {
  readonly code: WasmErrorCode;
  readonly message: string;
  readonly status?: number;
}

export interface PacketMeta {
  readonly index: number;
  readonly tsSec: number;
  readonly tsNsec: number;
  readonly capLen: number;
  readonly origLen: number;
  readonly dataOffset: number;
  readonly linkType: number;
  readonly interfaceId: number;
}

export interface CaptureIndex {
  readonly format: CaptureFormat;
  readonly packetCount: number;
  readonly truncated: boolean;
  readonly packets: readonly PacketMeta[];
}

export interface WorkerParseRequest {
  readonly id: number;
  readonly type: 'parse';
  readonly buffer: ArrayBuffer;
}

export type WorkerRequest = WorkerParseRequest;

export type WorkerResponse =
  | {
      readonly id: number;
      readonly ok: true;
      readonly result: CaptureIndex;
    }
  | {
      readonly id: number;
      readonly ok: false;
      readonly error: SerializedError;
    };
