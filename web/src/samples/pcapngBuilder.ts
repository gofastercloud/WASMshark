import type { SamplePacket } from './frames.ts';

export const PCAPNG_SHB_TYPE = 0x0a0d0d0a;
export const PCAPNG_IDB_TYPE = 0x00000001;
export const PCAPNG_EPB_TYPE = 0x00000006;
export const PCAPNG_BYTE_ORDER_MAGIC = 0x1a2b3c4d;
export const PCAPNG_VERSION_MAJOR = 1;
export const PCAPNG_VERSION_MINOR = 0;
export const PCAPNG_LINKTYPE_ETHERNET = 1;
export const PCAPNG_SHB_LEN = 28;
export const PCAPNG_IDB_LEN = 20;
export const PCAPNG_EPB_BASE_LEN = 32;
export const DEFAULT_PCAPNG_SNAPLEN = 65535;

export interface PcapngBuildOptions {
  readonly snaplen?: number;
  readonly linkType?: number;
}

function padTo4(len: number): number {
  return (len + 3) & ~3;
}

/**
 * Encodes packets into a little-endian `.pcapng` capture buffer with:
 * - Section Header Block (0x0a0d0d0a, byte-order magic 0x1a2b3c4d)
 * - Interface Description Block (0x00000001, Ethernet link-type 1)
 * - 32-bit-padded Enhanced Packet Blocks (0x00000006) with matching leading/trailing lengths
 */
export function buildPcapng(
  packets: readonly SamplePacket[],
  options: PcapngBuildOptions = {},
): Uint8Array {
  const snaplen = options.snaplen ?? DEFAULT_PCAPNG_SNAPLEN;
  const linkType = options.linkType ?? PCAPNG_LINKTYPE_ETHERNET;

  let totalLen = PCAPNG_SHB_LEN + PCAPNG_IDB_LEN;
  for (const pkt of packets) {
    if (pkt.tsUsec < 0 || pkt.tsUsec >= 1_000_000) {
      throw new RangeError(`Invalid tsUsec ${pkt.tsUsec}: expected [0, 999999]`);
    }
    const origLen = pkt.origLen ?? pkt.frame.length;
    if (origLen < pkt.frame.length) {
      throw new RangeError(`origLen (${origLen}) cannot be less than captured length (${pkt.frame.length})`);
    }
    totalLen += PCAPNG_EPB_BASE_LEN + padTo4(pkt.frame.length);
  }

  const out = new Uint8Array(totalLen);
  const view = new DataView(out.buffer);
  let offset = 0;

  // Section Header Block (28 bytes)
  view.setUint32(offset + 0, PCAPNG_SHB_TYPE, true);
  view.setUint32(offset + 4, PCAPNG_SHB_LEN, true);
  view.setUint32(offset + 8, PCAPNG_BYTE_ORDER_MAGIC, true);
  view.setUint16(offset + 12, PCAPNG_VERSION_MAJOR, true);
  view.setUint16(offset + 14, PCAPNG_VERSION_MINOR, true);
  view.setUint32(offset + 16, 0xffffffff, true); // section_length low (-1 = unspecified)
  view.setUint32(offset + 20, 0xffffffff, true); // section_length high
  view.setUint32(offset + 24, PCAPNG_SHB_LEN, true);
  offset += PCAPNG_SHB_LEN;

  // Interface Description Block (20 bytes; omitted options => default 10^-6s ts resolution)
  view.setUint32(offset + 0, PCAPNG_IDB_TYPE, true);
  view.setUint32(offset + 4, PCAPNG_IDB_LEN, true);
  view.setUint16(offset + 8, linkType, true);
  view.setUint16(offset + 10, 0, true); // reserved
  view.setUint32(offset + 12, snaplen, true);
  view.setUint32(offset + 16, PCAPNG_IDB_LEN, true);
  offset += PCAPNG_IDB_LEN;

  // Enhanced Packet Blocks
  for (const pkt of packets) {
    const capLen = pkt.frame.length;
    const origLen = pkt.origLen ?? capLen;
    const paddedCapLen = padTo4(capLen);
    const blockLen = PCAPNG_EPB_BASE_LEN + paddedCapLen;

    const totalUsec = BigInt(pkt.tsSec >>> 0) * 1_000_000n + BigInt(pkt.tsUsec >>> 0);
    const tsHigh = Number((totalUsec >> 32n) & 0xffffffffn);
    const tsLow = Number(totalUsec & 0xffffffffn);

    view.setUint32(offset + 0, PCAPNG_EPB_TYPE, true);
    view.setUint32(offset + 4, blockLen, true);
    view.setUint32(offset + 8, 0, true); // interface_id = 0
    view.setUint32(offset + 12, tsHigh, true);
    view.setUint32(offset + 16, tsLow, true);
    view.setUint32(offset + 20, capLen >>> 0, true);
    view.setUint32(offset + 24, origLen >>> 0, true);
    out.set(pkt.frame, offset + 28);
    // Padding bytes (28 + capLen .. 28 + paddedCapLen) remain 0 from Uint8Array initialization.
    view.setUint32(offset + 28 + paddedCapLen, blockLen, true);

    offset += blockLen;
  }

  return out;
}
