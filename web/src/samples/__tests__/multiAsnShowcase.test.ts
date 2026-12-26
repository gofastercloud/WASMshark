import { describe, expect, it } from 'vitest';
import { createBuiltinAsnTrie } from '../../asn/index.ts';
import {
  IP_PROTO_TCP,
  IP_PROTO_UDP,
  computeInternetChecksum,
  computeTransportChecksum,
  type Ipv4Address,
} from '../frames.ts';
import { SAMPLE_CAPTURES, getSampleById } from '../index.ts';
import {
  SHOWCASE_HOSTS,
  SHOWCASE_PACKET_COUNT,
  createMultiAsnShowcasePackets,
} from '../multiAsnShowcase.ts';
import {
  PCAPNG_BYTE_ORDER_MAGIC,
  PCAPNG_EPB_TYPE,
  PCAPNG_IDB_TYPE,
  PCAPNG_LINKTYPE_ETHERNET,
  PCAPNG_SHB_TYPE,
} from '../pcapngBuilder.ts';

interface DecodedFrame {
  readonly tsUsecTotal: bigint;
  readonly srcIp: Ipv4Address;
  readonly dstIp: Ipv4Address;
  readonly proto: number;
  readonly srcPort: number;
  readonly dstPort: number;
  readonly tcpSeq?: number;
  readonly tcpFlags?: number;
  readonly l7: Uint8Array;
}

function ipToString(ip: Ipv4Address): string {
  return `${ip[0]}.${ip[1]}.${ip[2]}.${ip[3]}`;
}

function decodePcapngAndFrames(buf: Uint8Array): DecodedFrame[] {
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  let offset = 0;
  let sawShb = false;
  let sawIdb = false;
  let prevTs = -1n;
  const decoded: DecodedFrame[] = [];

  while (offset < buf.length) {
    const blockType = view.getUint32(offset, true);
    const blockLen = view.getUint32(offset + 4, true);
    expect(blockLen % 4).toBe(0);
    expect(view.getUint32(offset + blockLen - 4, true)).toBe(blockLen);

    if (blockType === PCAPNG_SHB_TYPE) {
      expect(view.getUint32(offset + 8, true)).toBe(PCAPNG_BYTE_ORDER_MAGIC);
      sawShb = true;
    } else if (blockType === PCAPNG_IDB_TYPE) {
      expect(view.getUint16(offset + 8, true)).toBe(PCAPNG_LINKTYPE_ETHERNET);
      sawIdb = true;
    } else if (blockType === PCAPNG_EPB_TYPE) {
      const tsHigh = BigInt(view.getUint32(offset + 12, true));
      const tsLow = BigInt(view.getUint32(offset + 16, true));
      const tsUsecTotal = (tsHigh << 32n) | tsLow;
      expect(tsUsecTotal).toBeGreaterThanOrEqual(prevTs);
      prevTs = tsUsecTotal;

      const capLen = view.getUint32(offset + 20, true);
      const frame = buf.subarray(offset + 28, offset + 28 + capLen);
      const fView = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);

      expect(fView.getUint16(12, false)).toBe(0x0800);
      const ipOff = 14;
      expect(frame[ipOff]! >> 4).toBe(4);
      const ihl = (frame[ipOff]! & 0x0f) * 4;
      expect(ihl).toBe(20);
      expect(ipOff + fView.getUint16(ipOff + 2, false)).toBe(frame.length);
      expect(computeInternetChecksum(frame.subarray(ipOff, ipOff + ihl))).toBe(0);

      const srcIp: Ipv4Address = [
        frame[ipOff + 12]!,
        frame[ipOff + 13]!,
        frame[ipOff + 14]!,
        frame[ipOff + 15]!,
      ];
      const dstIp: Ipv4Address = [
        frame[ipOff + 16]!,
        frame[ipOff + 17]!,
        frame[ipOff + 18]!,
        frame[ipOff + 19]!,
      ];
      const proto = frame[ipOff + 9]!;
      const seg = frame.subarray(ipOff + ihl);
      const sView = new DataView(seg.buffer, seg.byteOffset, seg.byteLength);
      const srcPort = sView.getUint16(0, false);
      const dstPort = sView.getUint16(2, false);

      if (proto === IP_PROTO_UDP) {
        expect(computeTransportChecksum(srcIp, dstIp, IP_PROTO_UDP, seg)).toBe(
          sView.getUint16(6, false),
        );
        decoded.push({
          tsUsecTotal,
          srcIp,
          dstIp,
          proto,
          srcPort,
          dstPort,
          l7: seg.subarray(8),
        });
      } else if (proto === IP_PROTO_TCP) {
        expect(computeTransportChecksum(srcIp, dstIp, IP_PROTO_TCP, seg)).toBe(
          sView.getUint16(16, false),
        );
        const dataOff = ((seg[12]! >> 4) & 0x0f) * 4;
        decoded.push({
          tsUsecTotal,
          srcIp,
          dstIp,
          proto,
          srcPort,
          dstPort,
          tcpSeq: sView.getUint32(4, false),
          tcpFlags: seg[13]!,
          l7: seg.subarray(dataOff),
        });
      } else {
        throw new Error(`Unexpected IP protocol ${proto}`);
      }
    } else {
      throw new Error(`Unexpected PCAPNG block type 0x${blockType.toString(16)}`);
    }

    offset += blockLen;
  }

  expect(offset).toBe(buf.length);
  expect(sawShb).toBe(true);
  expect(sawIdb).toBe(true);
  return decoded;
}

function hasU16Sequence(bytes: Uint8Array, value: number): boolean {
  const hi = (value >>> 8) & 0xff;
  const lo = value & 0xff;
  for (let i = 0; i + 1 < bytes.length; i++) {
    if (bytes[i] === hi && bytes[i + 1] === lo) {
      return true;
    }
  }
  return false;
}

describe('multi-ASN PQC and anomaly showcase capture preset', () => {
  it('registers the showcase preset in SAMPLE_CAPTURES without breaking existing presets', () => {
    expect(SAMPLE_CAPTURES[0]?.id).toBe('dns-http-pcap');
    expect(SAMPLE_CAPTURES[1]?.id).toBe('dns-http-pcapng');

    const showcase = getSampleById('multi-asn-pqc-showcase');
    expect(showcase).toBeDefined();
    expect(showcase!.format).toBe('pcapng');
    expect(showcase!.packetCount).toBe(SHOWCASE_PACKET_COUNT);
    expect(showcase!.highlights?.length).toBeGreaterThanOrEqual(5);
    expect(showcase!.description).toContain('X25519MLKEM768');
  });

  it('is non-empty and 100% deterministic across invocations', () => {
    const sample = getSampleById('multi-asn-pqc-showcase')!;
    const a = sample.generate();
    const b = sample.generate();
    expect(a.length).toBeGreaterThan(1000);
    expect(a).toEqual(b);
    expect(createMultiAsnShowcasePackets()).toHaveLength(SHOWCASE_PACKET_COUNT);
  });

  it('spans multiple distinct ASNs and subnets in the offline ASN trie', () => {
    const trie = createBuiltinAsnTrie();
    const asns = new Set<string>();
    const classes = new Set<string>();

    for (const ip of Object.values(SHOWCASE_HOSTS)) {
      const match = trie.lookup(ipToString(ip));
      expect(match).not.toBeNull();
      classes.add(match!.networkClass);
      if (match!.asn) {
        asns.add(match!.asn);
      }
    }

    expect(classes.has('RFC1918')).toBe(true);
    expect(classes.has('PUBLIC')).toBe(true);
    expect(asns.size).toBeGreaterThanOrEqual(6);
    expect(asns).toContain('AS13335');
    expect(asns).toContain('AS15169');
    expect(asns).toContain('AS16509');
    expect(asns).toContain('AS54113');
    expect(asns).toContain('AS19281');
    expect(asns).toContain('AS20940');
  });

  it('decodes PQC X25519MLKEM768 TLS 1.3, QUIC, classical TLS 1.2, DNS anomaly, and TCP retransmit/RST', () => {
    const frames = decodePcapngAndFrames(getSampleById('multi-asn-pqc-showcase')!.generate());
    expect(frames).toHaveLength(SHOWCASE_PACKET_COUNT);

    // 1. PQC X25519MLKEM768 TLS 1.3 handshake (AS13335 Cloudflare)
    const pqcFrames = frames.filter(
      (f) =>
        (ipToString(f.dstIp) === ipToString(SHOWCASE_HOSTS.cloudflarePqc) ||
          ipToString(f.srcIp) === ipToString(SHOWCASE_HOSTS.cloudflarePqc)) &&
        f.l7.length > 0 &&
        f.l7[0] === 0x16,
    );
    expect(pqcFrames.length).toBe(2);
    expect(hasU16Sequence(pqcFrames[0]!.l7, 0x11ec)).toBe(true);
    expect(hasU16Sequence(pqcFrames[1]!.l7, 0x11ec)).toBe(true);
    expect(hasU16Sequence(pqcFrames[1]!.l7, 0x0304)).toBe(true);

    // 2. QUIC v1 Initial & Handshake packets (AS15169 Google)
    const quicFrames = frames.filter(
      (f) =>
        f.proto === IP_PROTO_UDP &&
        (ipToString(f.dstIp) === ipToString(SHOWCASE_HOSTS.googleQuic) ||
          ipToString(f.srcIp) === ipToString(SHOWCASE_HOSTS.googleQuic)),
    );
    expect(quicFrames.length).toBe(2);
    for (const qf of quicFrames) {
      expect((qf.l7[0]! & 0xc0) === 0xc0).toBe(true); // Long header + fixed bit
      const qView = new DataView(qf.l7.buffer, qf.l7.byteOffset, qf.l7.byteLength);
      expect(qView.getUint32(1, false)).toBe(0x00000001); // QUIC v1
    }

    // 3. Classical TLS 1.2 ECDHE (AS16509 AWS & AS54113 Fastly)
    const awsTls = frames.filter(
      (f) =>
        ipToString(f.srcIp) === ipToString(SHOWCASE_HOSTS.awsClassical) &&
        f.l7.length > 0 &&
        f.l7[0] === 0x16,
    );
    const fastlyTls = frames.filter(
      (f) =>
        ipToString(f.srcIp) === ipToString(SHOWCASE_HOSTS.fastlyClassical) &&
        f.l7.length > 0 &&
        f.l7[0] === 0x16,
    );
    expect(awsTls.length).toBe(1);
    expect(fastlyTls.length).toBe(1);
    expect(hasU16Sequence(awsTls[0]!.l7, 0xc02f)).toBe(true);
    expect(hasU16Sequence(fastlyTls[0]!.l7, 0xc02f)).toBe(true);

    // 4. DNS anomaly: long high-entropy label + NXDOMAIN response (AS19281 Quad9)
    const dnsFrames = frames.filter(
      (f) =>
        f.proto === IP_PROTO_UDP &&
        (f.dstPort === 53 || f.srcPort === 53),
    );
    expect(dnsFrames.length).toBe(2);
    const dnsQuery = dnsFrames[0]!.l7;
    const dnsResp = dnsFrames[1]!.l7;
    expect(dnsQuery[12]!).toBeGreaterThanOrEqual(20); // High-entropy label >= 20 bytes
    expect(dnsResp[3]! & 0x0f).toBe(3); // RCODE = NXDOMAIN

    // 5. Weak TLS 1.0 RSA-KEX + TCP retransmit + RST burst (AS20940 Akamai)
    const akamaiFrames = frames.filter(
      (f) =>
        ipToString(f.dstIp) === ipToString(SHOWCASE_HOSTS.akamaiLegacy) ||
        ipToString(f.srcIp) === ipToString(SHOWCASE_HOSTS.akamaiLegacy),
    );
    const clientDataSeqs = akamaiFrames
      .filter(
        (f) =>
          ipToString(f.dstIp) === ipToString(SHOWCASE_HOSTS.akamaiLegacy) &&
          f.l7.length > 0,
      )
      .map((f) => f.tcpSeq);
    expect(clientDataSeqs.length).toBe(2);
    expect(clientDataSeqs[0]).toBe(clientDataSeqs[1]); // TCP retransmission

    const rstPackets = akamaiFrames.filter((f) => ((f.tcpFlags ?? 0) & 0x04) !== 0);
    expect(rstPackets.length).toBe(3); // 3-packet RST burst
  });
});
