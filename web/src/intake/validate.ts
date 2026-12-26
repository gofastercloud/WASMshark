export const ALLOWED_CAPTURE_EXTENSIONS = ['.pcap', '.pcapng'] as const;
export type AllowedCaptureExtension = (typeof ALLOWED_CAPTURE_EXTENSIONS)[number];

export type DetectedCaptureFormat = 'pcap' | 'pcapng';

export const DEFAULT_MAX_CAPTURE_BYTES = 512 * 1024 * 1024; // 512 MiB
export const SOFT_WARN_CAPTURE_BYTES = 250 * 1024 * 1024; // 250 MiB

const PCAP_MAGICS = new Set<number>([
  0xa1b2c3d4, // libpcap big-endian (microsecond)
  0xd4c3b2a1, // libpcap little-endian (microsecond)
  0xa1b23c4d, // libpcap big-endian (nanosecond)
  0x4d3cb2a1, // libpcap little-endian (nanosecond)
]);

const PCAPNG_SHB_MAGIC = 0x0a0d0d0a;

export type ValidationErrorCode =
  | 'INVALID_EXTENSION'
  | 'EMPTY_FILE'
  | 'FILE_TOO_LARGE'
  | 'TOO_SHORT'
  | 'INVALID_MAGIC';

export interface ValidateCaptureOptions {
  readonly maxBytes?: number;
  readonly softWarnBytes?: number;
}

export type CaptureValidationResult =
  | {
      readonly ok: true;
      readonly format: DetectedCaptureFormat;
      readonly extension: AllowedCaptureExtension;
      readonly byteLength: number;
      readonly warning?: string;
    }
  | {
      readonly ok: false;
      readonly code: ValidationErrorCode;
      readonly message: string;
    };

export type CaptureMetaValidationResult =
  | {
      readonly ok: true;
      readonly extension: AllowedCaptureExtension;
      readonly byteLength: number;
      readonly warning?: string;
    }
  | {
      readonly ok: false;
      readonly code: 'INVALID_EXTENSION' | 'EMPTY_FILE' | 'FILE_TOO_LARGE';
      readonly message: string;
    };

function resolveMaxBytes(options?: ValidateCaptureOptions): number {
  const maxBytes = options?.maxBytes ?? DEFAULT_MAX_CAPTURE_BYTES;
  if (!Number.isFinite(maxBytes) || maxBytes <= 0) {
    throw new RangeError(`Invalid maxBytes limit: ${maxBytes}`);
  }
  return maxBytes;
}

function resolveSoftWarnBytes(options?: ValidateCaptureOptions): number {
  const softWarnBytes = options?.softWarnBytes ?? SOFT_WARN_CAPTURE_BYTES;
  if (!Number.isFinite(softWarnBytes) || softWarnBytes < 0) {
    throw new RangeError(`Invalid softWarnBytes limit: ${softWarnBytes}`);
  }
  return softWarnBytes;
}

function buildSoftSizeWarning(
  filename: string,
  byteLength: number,
  softWarnBytes: number,
): string | undefined {
  if (byteLength <= softWarnBytes) {
    return undefined;
  }
  const mib = 1024 * 1024;
  if (softWarnBytes >= mib) {
    const sizeMiB = (byteLength / mib).toFixed(1);
    const warnMiB = Math.round(softWarnBytes / mib);
    return `Large capture "${filename}" (${sizeMiB} MiB) exceeds ${warnMiB} MiB; parsing and dissection may take longer.`;
  }
  return `Large capture "${filename}" (${byteLength} bytes) exceeds ${softWarnBytes} bytes; parsing and dissection may take longer.`;
}

/**
 * Returns the normalized capture extension (`.pcap` or `.pcapng`) if allowed,
 * or `null` otherwise.
 */
export function hasAllowedExtension(
  filename: string,
): AllowedCaptureExtension | null {
  const lower = filename.trim().toLowerCase();
  for (const ext of ALLOWED_CAPTURE_EXTENSIONS) {
    if (lower.endsWith(ext)) {
      return ext;
    }
  }
  return null;
}

/**
 * Sniffs the first 4 bytes of a capture buffer against libpcap (LE/BE,
 * microsecond/nanosecond) and PCAPNG Section Header Block magic values.
 */
export function sniffCaptureMagic(
  bytes: Uint8Array,
): DetectedCaptureFormat | null {
  if (bytes.byteLength < 4) {
    return null;
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, 4);
  const magic = view.getUint32(0, false);
  if (PCAP_MAGICS.has(magic)) {
    return 'pcap';
  }
  if (magic === PCAPNG_SHB_MAGIC) {
    return 'pcapng';
  }
  return null;
}

/**
 * Validates capture file metadata (extension and byte size) before reading
 * file contents into memory.
 */
export function validateCaptureMeta(
  filename: string,
  byteLength: number,
  options?: ValidateCaptureOptions,
): CaptureMetaValidationResult {
  const maxBytes = resolveMaxBytes(options);
  const softWarnBytes = resolveSoftWarnBytes(options);
  const extension = hasAllowedExtension(filename);
  if (!extension) {
    return {
      ok: false,
      code: 'INVALID_EXTENSION',
      message: `Unsupported file extension for "${filename}". Expected .pcap or .pcapng.`,
    };
  }
  if (byteLength <= 0) {
    return {
      ok: false,
      code: 'EMPTY_FILE',
      message: `Capture "${filename}" is empty.`,
    };
  }
  if (byteLength > maxBytes) {
    return {
      ok: false,
      code: 'FILE_TOO_LARGE',
      message: `Capture "${filename}" (${byteLength} bytes) exceeds the ${maxBytes}-byte limit.`,
    };
  }
  const warning = buildSoftSizeWarning(filename, byteLength, softWarnBytes);
  return {
    ok: true,
    extension,
    byteLength,
    ...(warning !== undefined ? { warning } : {}),
  };
}

/**
 * Validates a capture's filename extension, byte size limit, and magic bytes.
 */
export function validateCapture(
  filename: string,
  bytes: Uint8Array,
  options?: ValidateCaptureOptions,
): CaptureValidationResult {
  const meta = validateCaptureMeta(filename, bytes.byteLength, options);
  if (!meta.ok) {
    return meta;
  }
  if (bytes.byteLength < 4) {
    return {
      ok: false,
      code: 'TOO_SHORT',
      message: `Capture "${filename}" is too short (${bytes.byteLength} bytes) to contain a valid header.`,
    };
  }
  const format = sniffCaptureMagic(bytes);
  if (!format) {
    return {
      ok: false,
      code: 'INVALID_MAGIC',
      message: `Capture "${filename}" does not start with valid PCAP or PCAPNG magic bytes.`,
    };
  }
  return {
    ok: true,
    format,
    extension: meta.extension,
    byteLength: bytes.byteLength,
    ...(meta.warning !== undefined ? { warning: meta.warning } : {}),
  };
}
