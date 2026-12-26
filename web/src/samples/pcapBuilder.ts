import type { SamplePacket } from './frames.ts';

export const PCAP_MAGIC_LE = 0xa1b2c3d4;
export const PCAP_VERSION_MAJOR = 2;
export const PCAP_VERSION_MINOR = 4;
export const PCAP_LINKTYPE_ETHERNET = 1;
export const PCAP_GLOBAL_HEADER_LEN = 24;
export const PCAP_PACKET_HEADER_LEN = 16;
export const DEFAULT_SNAPLEN = 65535;

export interface PcapBuildOptions {
  readonly snaplen?: number;
  readonly linkType?: number;
}

/**
 * Encodes packets into a classic little-endian `.pcap` capture buffer
 * (24-byte global header followed by 16-byte packet headers and frame payloads).
 */
export function buildPcap(
  packets: readonly SamplePacket[],
  options: PcapBuildOptions = {},
): Uint8Array {
  const snaplen = options.snaplen ?? DEFAULT_SNAPLEN;
  const linkType = options.linkType ?? PCAP_LINKTYPE_ETHERNET;

  let totalLen = PCAP_GLOBAL_HEADER_LEN;
  for (const pkt of packets) {
    if (pkt.tsUsec < 0 || pkt.tsUsec >= 1_000_000) {
      throw new RangeError(`Invalid tsUsec ${pkt.tsUsec}: expected [0, 999999]`);
    }
    const origLen = pkt.origLen ?? pkt.frame.length;
    if (origLen < pkt.frame.length) {
      throw new RangeError(`origLen (${origLen}) cannot be less than captured length (${pkt.frame.length})`);
    }
    totalLen += PCAP_PACKET_HEADER_LEN + pkt.frame.length;
  }

  const out = new Uint8Array(totalLen);
  const view = new DataView(out.buffer);

  // 24-byte global header (little-endian)
  view.setUint32(0, PCAP_MAGIC_LE, true);
  view.setUint16(4, PCAP_VERSION_MAJOR, true);
  view.setUint16(6, PCAP_VERSION_MINOR, true);
  view.setInt32(8, 0, true); // thiszone
  view.setUint32(12, 0, true); // sigfigs
  view.setUint32(16, snaplen, true);
  view.setUint32(20, linkType, true);

  let offset = PCAP_GLOBAL_HEADER_LEN;
  for (const pkt of packets) {
    const origLen = pkt.origLen ?? pkt.frame.length;
    view.setUint32(offset + 0, pkt.tsSec >>> 0, true);
    view.setUint32(offset + 4, pkt.tsUsec >>> 0, true);
    view.setUint32(offset + 8, pkt.frame.length >>> 0, true);
    view.setUint32(offset + 12, origLen >>> 0, true);
    out.set(pkt.frame, offset + PCAP_PACKET_HEADER_LEN);
    offset += PCAP_PACKET_HEADER_LEN + pkt.frame.length;
  }

  return out;
}
