import { describe, expect, it } from 'vitest';
import {
  BASE_TS_SEC,
  CLIENT_IP,
  DNS_SERVER_IP,
  ETHERNET_TYPE_IPV4,
  HTTP_SERVER_IP,
  IP_PROTO_TCP,
  IP_PROTO_UDP,
  computeInternetChecksum,
  computeTransportChecksum,
  type Ipv4Address,
} from './frames.ts';
import {
  PCAP_GLOBAL_HEADER_LEN,
  PCAP_LINKTYPE_ETHERNET,
  PCAP_MAGIC_LE,
  PCAP_PACKET_HEADER_LEN,
  PCAP_VERSION_MAJOR,
  PCAP_VERSION_MINOR,
  buildPcap,
} from './pcapBuilder.ts';
import {
  PCAPNG_BYTE_ORDER_MAGIC,
  PCAPNG_EPB_TYPE,
  PCAPNG_IDB_TYPE,
  PCAPNG_LINKTYPE_ETHERNET,
  PCAPNG_SHB_TYPE,
  PCAPNG_VERSION_MAJOR,
  PCAPNG_VERSION_MINOR,
  buildPcapng,
} from './pcapngBuilder.ts';
import { SAMPLE_CAPTURES, getSampleById } from './index.ts';

function isRfc5737Ip(ip: Ipv4Address): boolean {
  const [a, b, c] = ip;
  return (
    (a === 192 && b === 0 && c === 2) ||
    (a === 198 && b === 51 && c === 100) ||
    (a === 203 && b === 0 && c === 113)
  );
}

function readIp(buf: Uint8Array, offset: number): Ipv4Address {
  return [buf[offset]!, buf[offset + 1]!, buf[offset + 2]!, buf[offset + 3]!];
}

function extractPcapFrames(buf: Uint8Array): Uint8Array[] {
  expect(buf.length).toBeGreaterThanOrEqual(PCAP_GLOBAL_HEADER_LEN);
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);

  expect(view.getUint32(0, true)).toBe(PCAP_MAGIC_LE);
  expect(view.getUint16(4, true)).toBe(PCAP_VERSION_MAJOR);
  expect(view.getUint16(6, true)).toBe(PCAP_VERSION_MINOR);
  expect(view.getUint32(16, true)).toBeGreaterThan(0);
  expect(view.getUint32(20, true)).toBe(PCAP_LINKTYPE_ETHERNET);

  const frames: Uint8Array[] = [];
  let offset = PCAP_GLOBAL_HEADER_LEN;
  let prevTimestamp = -1n;

  while (offset < buf.length) {
    expect(offset + PCAP_PACKET_HEADER_LEN).toBeLessThanOrEqual(buf.length);
    const tsSec = view.getUint32(offset + 0, true);
    const tsUsec = view.getUint32(offset + 4, true);
    const inclLen = view.getUint32(offset + 8, true);
    const origLen = view.getUint32(offset + 12, true);

    expect(tsUsec).toBeLessThan(1_000_000);
    expect(inclLen).toBeGreaterThan(0);
    expect(inclLen).toBeLessThanOrEqual(origLen);

    const timestamp = BigInt(tsSec) * 1_000_000n + BigInt(tsUsec);
    expect(timestamp).toBeGreaterThanOrEqual(prevTimestamp);
    prevTimestamp = timestamp;

    const frameStart = offset + PCAP_PACKET_HEADER_LEN;
    const frameEnd = frameStart + inclLen;
    expect(frameEnd).toBeLessThanOrEqual(buf.length);
    frames.push(buf.subarray(frameStart, frameEnd));
    offset = frameEnd;
  }

  expect(offset).toBe(buf.length);
  return frames;
}

function extractPcapngFrames(buf: Uint8Array): Uint8Array[] {
  expect(buf.length).toBeGreaterThanOrEqual(48);
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);

  let offset = 0;
  let sawShb = false;
  let sawIdb = false;
  const frames: Uint8Array[] = [];

  while (offset < buf.length) {
    expect(offset + 12).toBeLessThanOrEqual(buf.length);
    const blockType = view.getUint32(offset + 0, true);
    const blockLen = view.getUint32(offset + 4, true);

    expect(blockLen % 4).toBe(0);
    expect(blockLen).toBeGreaterThanOrEqual(12);
    expect(offset + blockLen).toBeLessThanOrEqual(buf.length);

    const trailingLen = view.getUint32(offset + blockLen - 4, true);
    expect(trailingLen).toBe(blockLen);

    if (blockType === PCAPNG_SHB_TYPE) {
      expect(offset).toBe(0);
      expect(view.getUint32(offset + 8, true)).toBe(PCAPNG_BYTE_ORDER_MAGIC);
      expect(view.getUint16(offset + 12, true)).toBe(PCAPNG_VERSION_MAJOR);
      expect(view.getUint16(offset + 14, true)).toBe(PCAPNG_VERSION_MINOR);
      sawShb = true;
    } else if (blockType === PCAPNG_IDB_TYPE) {
      expect(sawShb).toBe(true);
      expect(view.getUint16(offset + 8, true)).toBe(PCAPNG_LINKTYPE_ETHERNET);
      expect(view.getUint32(offset + 12, true)).toBeGreaterThan(0);
      sawIdb = true;
    } else if (blockType === PCAPNG_EPB_TYPE) {
      expect(sawIdb).toBe(true);
      const capLen = view.getUint32(offset + 20, true);
      const origLen = view.getUint32(offset + 24, true);
      expect(capLen).toBeLessThanOrEqual(origLen);

      const paddedCapLen = (capLen + 3) & ~3;
      expect(blockLen).toBe(32 + paddedCapLen);

      const frameStart = offset + 28;
      const frameEnd = frameStart + capLen;
      frames.push(buf.subarray(frameStart, frameEnd));

      for (let p = frameEnd; p < frameStart + paddedCapLen; p++) {
        expect(buf[p]).toBe(0);
      }
    } else {
      throw new Error(`Unexpected PCAPNG block type: 0x${blockType.toString(16)}`);
    }

    offset += blockLen;
  }

  expect(offset).toBe(buf.length);
  expect(sawShb).toBe(true);
  expect(sawIdb).toBe(true);
  return frames;
}

function assertValidEthernetIpv4Frames(frames: readonly Uint8Array[]): void {
  expect(frames.length).toBeGreaterThanOrEqual(4);
  let sawUdp = false;
  let sawTcp = false;

  for (const frame of frames) {
    expect(frame.length).toBeGreaterThanOrEqual(34);
    const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
    expect(view.getUint16(12, false)).toBe(ETHERNET_TYPE_IPV4);

    const ipOffset = 14;
    const versionIhl = frame[ipOffset]!;
    expect(versionIhl >> 4).toBe(4);
    const ihlBytes = (versionIhl & 0x0f) * 4;
    expect(ihlBytes).toBe(20);

    const totalLen = view.getUint16(ipOffset + 2, false);
    expect(ipOffset + totalLen).toBe(frame.length);

    const ipHeader = frame.subarray(ipOffset, ipOffset + ihlBytes);
    expect(computeInternetChecksum(ipHeader)).toBe(0);

    const srcIp = readIp(frame, ipOffset + 12);
    const dstIp = readIp(frame, ipOffset + 16);
    expect(isRfc5737Ip(srcIp)).toBe(true);
    expect(isRfc5737Ip(dstIp)).toBe(true);

    const proto = frame[ipOffset + 9]!;
    const segment = frame.subarray(ipOffset + ihlBytes);
    const segView = new DataView(segment.buffer, segment.byteOffset, segment.byteLength);

    if (proto === IP_PROTO_UDP) {
      sawUdp = true;
      const recordedChecksum = segView.getUint16(6, false);
      expect(computeTransportChecksum(srcIp, dstIp, IP_PROTO_UDP, segment)).toBe(recordedChecksum);
    } else if (proto === IP_PROTO_TCP) {
      sawTcp = true;
      const recordedChecksum = segView.getUint16(16, false);
      expect(computeTransportChecksum(srcIp, dstIp, IP_PROTO_TCP, segment)).toBe(recordedChecksum);
    } else {
      throw new Error(`Unexpected IP protocol ${proto}`);
    }
  }

  expect(sawUdp).toBe(true);
  expect(sawTcp).toBe(true);
}

describe('synthetic sample capture catalog', () => {
  it('exposes at least one pcap and one pcapng sample with unique metadata', () => {
    const pcapSamples = SAMPLE_CAPTURES.filter((s) => s.format === 'pcap');
    const pcapngSamples = SAMPLE_CAPTURES.filter((s) => s.format === 'pcapng');
    expect(pcapSamples.length).toBeGreaterThanOrEqual(1);
    expect(pcapngSamples.length).toBeGreaterThanOrEqual(1);

    const ids = new Set(SAMPLE_CAPTURES.map((s) => s.id));
    const filenames = new Set(SAMPLE_CAPTURES.map((s) => s.filename));
    expect(ids.size).toBe(SAMPLE_CAPTURES.length);
    expect(filenames.size).toBe(SAMPLE_CAPTURES.length);

    for (const sample of SAMPLE_CAPTURES) {
      expect(sample.id.length).toBeGreaterThan(0);
      expect(sample.name.length).toBeGreaterThan(0);
      expect(sample.filename.endsWith(`.${sample.format}`)).toBe(true);
      expect(sample.description.length).toBeGreaterThan(0);
      expect(getSampleById(sample.id)).toBe(sample);
    }
    expect(getSampleById('nonexistent-sample')).toBeUndefined();
  });

  it('generates byte-for-byte deterministic captures across repeated calls', () => {
    for (const sample of SAMPLE_CAPTURES) {
      const first = sample.generate();
      const second = sample.generate();
      expect(first).toEqual(second);
      expect(first).not.toBe(second);

      // Mutating one output must not affect subsequent calls.
      first[0] = (first[0]! + 1) & 0xff;
      expect(sample.generate()).toEqual(second);
    }
  });

  it('validates PCAP and PCAPNG framing, alignment, and IPv4/transport checksums', () => {
    const pcapSample = SAMPLE_CAPTURES.find((s) => s.format === 'pcap')!;
    const pcapngSample = SAMPLE_CAPTURES.find((s) => s.format === 'pcapng')!;

    const pcapFrames = extractPcapFrames(pcapSample.generate());
    const pcapngFrames = extractPcapngFrames(pcapngSample.generate());

    assertValidEthernetIpv4Frames(pcapFrames);
    assertValidEthernetIpv4Frames(pcapngFrames);
    expect(pcapFrames.map((f) => Array.from(f))).toEqual(pcapngFrames.map((f) => Array.from(f)));
  });

  it('pads unaligned EPB frame lengths to 4-byte boundaries with zero bytes', () => {
    const oddFrame = new Uint8Array(61).fill(0xab);
    const buf = buildPcapng([
      {
        tsSec: BASE_TS_SEC,
        tsUsec: 42,
        frame: oddFrame,
      },
    ]);

    const frames = extractPcapngFrames(buf);
    expect(frames).toHaveLength(1);
    expect(frames[0]).toEqual(oddFrame);
  });

  it('rejects invalid packet timestamps and lengths fail-closed', () => {
    const dummyFrame = new Uint8Array(60);
    expect(() =>
      buildPcap([{ tsSec: BASE_TS_SEC, tsUsec: 1_000_000, frame: dummyFrame }]),
    ).toThrow(RangeError);
    expect(() =>
      buildPcapng([{ tsSec: BASE_TS_SEC, tsUsec: -1, frame: dummyFrame }]),
    ).toThrow(RangeError);
    expect(() =>
      buildPcap([{ tsSec: BASE_TS_SEC, tsUsec: 0, frame: dummyFrame, origLen: 10 }]),
    ).toThrow(RangeError);
    expect(() =>
      buildPcapng([{ tsSec: BASE_TS_SEC, tsUsec: 0, frame: dummyFrame, origLen: 10 }]),
    ).toThrow(RangeError);

    // Ensure RFC 5737 constants remain distinct documentation ranges.
    expect(isRfc5737Ip(CLIENT_IP)).toBe(true);
    expect(isRfc5737Ip(DNS_SERVER_IP)).toBe(true);
    expect(isRfc5737Ip(HTTP_SERVER_IP)).toBe(true);
  });
});
