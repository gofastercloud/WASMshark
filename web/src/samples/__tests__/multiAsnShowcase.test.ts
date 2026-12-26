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

interface TlsRecord {
  readonly contentType: number;
  readonly recordVersion: number;
  readonly fragment: Uint8Array;
}

interface ParsedClientHello {
  readonly legacyVersion: number;
  readonly random: Uint8Array;
  readonly legacySessionId: Uint8Array;
  readonly cipherSuites: readonly number[];
  readonly compressionMethods: Uint8Array;
  readonly extensions: ReadonlyMap<number, Uint8Array>;
  readonly sni?: string;
  readonly supportedGroups: readonly number[];
  readonly supportedVersions: readonly number[];
  readonly keyShareGroups: readonly number[];
}

interface ParsedServerHello {
  readonly legacyVersion: number;
  readonly random: Uint8Array;
  readonly legacySessionIdEcho: Uint8Array;
  readonly cipherSuite: number;
  readonly compressionMethod: number;
  readonly extensions: ReadonlyMap<number, Uint8Array>;
  readonly supportedVersion?: number;
  readonly keyShareGroup?: number;
}

function readU16Be(bytes: Uint8Array, offset: number): number {
  expect(offset + 2).toBeLessThanOrEqual(bytes.length);
  return (bytes[offset]! << 8) | bytes[offset + 1]!;
}

function readU16List(bytes: Uint8Array): number[] {
  expect(bytes.length % 2).toBe(0);
  const out: number[] = [];
  for (let i = 0; i < bytes.length; i += 2) {
    out.push(readU16Be(bytes, i));
  }
  return out;
}

function parseTlsRecord(bytes: Uint8Array): TlsRecord {
  expect(bytes.length).toBeGreaterThanOrEqual(5);
  const contentType = bytes[0]!;
  const recordVersion = readU16Be(bytes, 1);
  const recordLen = readU16Be(bytes, 3);
  expect(5 + recordLen).toBe(bytes.length);
  return {
    contentType,
    recordVersion,
    fragment: bytes.subarray(5),
  };
}

function parseTlsHandshake(bytes: Uint8Array): { msgType: number; body: Uint8Array } {
  expect(bytes.length).toBeGreaterThanOrEqual(4);
  const msgType = bytes[0]!;
  const len = (bytes[1]! << 16) | (bytes[2]! << 8) | bytes[3]!;
  expect(4 + len).toBe(bytes.length);
  return { msgType, body: bytes.subarray(4) };
}

function parseTlsExtensions(bytes: Uint8Array): Map<number, Uint8Array> {
  const exts = new Map<number, Uint8Array>();
  let off = 0;
  while (off < bytes.length) {
    const extType = readU16Be(bytes, off);
    const extLen = readU16Be(bytes, off + 2);
    off += 4;
    expect(off + extLen).toBeLessThanOrEqual(bytes.length);
    exts.set(extType, bytes.subarray(off, off + extLen));
    off += extLen;
  }
  expect(off).toBe(bytes.length);
  return exts;
}

function parseClientHello(handshakeBytes: Uint8Array): ParsedClientHello {
  const { msgType, body } = parseTlsHandshake(handshakeBytes);
  expect(msgType).toBe(0x01);

  let off = 0;
  const legacyVersion = readU16Be(body, off);
  off += 2;
  const random = body.subarray(off, off + 32);
  expect(random.length).toBe(32);
  off += 32;

  const sessionIdLen = body[off]!;
  off += 1;
  const legacySessionId = body.subarray(off, off + sessionIdLen);
  expect(legacySessionId.length).toBe(sessionIdLen);
  off += sessionIdLen;

  const csLen = readU16Be(body, off);
  off += 2;
  const cipherSuites = readU16List(body.subarray(off, off + csLen));
  off += csLen;

  const compLen = body[off]!;
  off += 1;
  const compressionMethods = body.subarray(off, off + compLen);
  expect(compressionMethods.length).toBe(compLen);
  off += compLen;

  const extBlockLen = readU16Be(body, off);
  off += 2;
  expect(off + extBlockLen).toBe(body.length);
  const extensions = parseTlsExtensions(body.subarray(off, off + extBlockLen));

  let sni: string | undefined;
  const sniExt = extensions.get(0x0000);
  if (sniExt) {
    const listLen = readU16Be(sniExt, 0);
    expect(2 + listLen).toBe(sniExt.length);
    expect(sniExt[2]).toBe(0x00);
    const nameLen = readU16Be(sniExt, 3);
    sni = new TextDecoder().decode(sniExt.subarray(5, 5 + nameLen));
  }

  const groupsExt = extensions.get(0x000a);
  const supportedGroups = groupsExt ? readU16List(groupsExt.subarray(2, 2 + readU16Be(groupsExt, 0))) : [];

  const versionsExt = extensions.get(0x002b);
  const supportedVersions = versionsExt ? readU16List(versionsExt.subarray(1, 1 + versionsExt[0]!)) : [];

  const keyShareGroups: number[] = [];
  const ksExt = extensions.get(0x0033);
  if (ksExt) {
    const ksListLen = readU16Be(ksExt, 0);
    expect(2 + ksListLen).toBe(ksExt.length);
    let kOff = 2;
    while (kOff < ksExt.length) {
      keyShareGroups.push(readU16Be(ksExt, kOff));
      const kLen = readU16Be(ksExt, kOff + 2);
      kOff += 4 + kLen;
    }
    expect(kOff).toBe(ksExt.length);
  }

  return {
    legacyVersion,
    random,
    legacySessionId,
    cipherSuites,
    compressionMethods,
    extensions,
    sni,
    supportedGroups,
    supportedVersions,
    keyShareGroups,
  };
}

function parseServerHello(handshakeBytes: Uint8Array): ParsedServerHello {
  const { msgType, body } = parseTlsHandshake(handshakeBytes);
  expect(msgType).toBe(0x02);

  let off = 0;
  const legacyVersion = readU16Be(body, off);
  off += 2;
  const random = body.subarray(off, off + 32);
  expect(random.length).toBe(32);
  off += 32;

  const sessionIdLen = body[off]!;
  off += 1;
  const legacySessionIdEcho = body.subarray(off, off + sessionIdLen);
  expect(legacySessionIdEcho.length).toBe(sessionIdLen);
  off += sessionIdLen;

  const cipherSuite = readU16Be(body, off);
  off += 2;
  const compressionMethod = body[off]!;
  off += 1;

  let extensions = new Map<number, Uint8Array>();
  if (off < body.length) {
    const extBlockLen = readU16Be(body, off);
    off += 2;
    expect(off + extBlockLen).toBe(body.length);
    extensions = parseTlsExtensions(body.subarray(off, off + extBlockLen));
  } else {
    expect(off).toBe(body.length);
  }

  const svExt = extensions.get(0x002b);
  const supportedVersion = svExt ? readU16Be(svExt, 0) : undefined;
  const ksExt = extensions.get(0x0033);
  const keyShareGroup = ksExt ? readU16Be(ksExt, 0) : undefined;

  return {
    legacyVersion,
    random,
    legacySessionIdEcho,
    cipherSuite,
    compressionMethod,
    extensions,
    supportedVersion,
    keyShareGroup,
  };
}

function readQuicVarint(bytes: Uint8Array, offset: number): { value: number; nextOffset: number } {
  const first = bytes[offset]!;
  const prefix = first >>> 6;
  if (prefix === 0) {
    return { value: first & 0x3f, nextOffset: offset + 1 };
  }
  if (prefix === 1) {
    return { value: ((first & 0x3f) << 8) | bytes[offset + 1]!, nextOffset: offset + 2 };
  }
  throw new Error(`Unsupported QUIC varint prefix ${prefix}`);
}

function extractQuicCryptoPayload(packet: Uint8Array): {
  packetType: number;
  version: number;
  dcid: Uint8Array;
  scid: Uint8Array;
  cryptoData: Uint8Array;
} {
  expect(packet[0]! & 0xc0).toBe(0xc0);
  const packetType = (packet[0]! >>> 4) & 0x03;
  const view = new DataView(packet.buffer, packet.byteOffset, packet.byteLength);
  const version = view.getUint32(1, false);
  let off = 5;

  const dcidLen = packet[off++]!;
  const dcid = packet.subarray(off, off + dcidLen);
  off += dcidLen;
  const scidLen = packet[off++]!;
  const scid = packet.subarray(off, off + scidLen);
  off += scidLen;

  if (packetType === 0) {
    const tokenLen = readQuicVarint(packet, off);
    off = tokenLen.nextOffset + tokenLen.value;
  }

  const payloadLen = readQuicVarint(packet, off);
  off = payloadLen.nextOffset;
  expect(off + payloadLen.value).toBe(packet.length);

  off += 2; // 2-byte PN
  expect(packet[off++]).toBe(0x06); // CRYPTO frame
  const cryptoOffset = readQuicVarint(packet, off);
  expect(cryptoOffset.value).toBe(0);
  const cryptoLen = readQuicVarint(packet, cryptoOffset.nextOffset);
  const cryptoData = packet.subarray(cryptoLen.nextOffset, cryptoLen.nextOffset + cryptoLen.value);
  expect(cryptoData.length).toBe(cryptoLen.value);

  return { packetType, version, dcid, scid, cryptoData };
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
    const pqcChRec = parseTlsRecord(pqcFrames[0]!.l7);
    const pqcShRec = parseTlsRecord(pqcFrames[1]!.l7);
    const pqcCh = parseClientHello(pqcChRec.fragment);
    const pqcSh = parseServerHello(pqcShRec.fragment);
    expect(pqcCh.sni).toBe('pqc.cloudflare.example');
    expect(pqcCh.supportedGroups).toContain(0x11ec);
    expect(pqcCh.keyShareGroups).toContain(0x11ec);
    expect(pqcCh.supportedVersions).toContain(0x0304);
    expect(pqcSh.cipherSuite).toBe(0x1301);
    expect(pqcSh.supportedVersion).toBe(0x0304);
    expect(pqcSh.keyShareGroup).toBe(0x11ec);
    expect(pqcSh.legacySessionIdEcho).toEqual(pqcCh.legacySessionId);

    // 2. QUIC v1 Initial & Handshake packets (AS15169 Google)
    const quicFrames = frames.filter(
      (f) =>
        f.proto === IP_PROTO_UDP &&
        (ipToString(f.dstIp) === ipToString(SHOWCASE_HOSTS.googleQuic) ||
          ipToString(f.srcIp) === ipToString(SHOWCASE_HOSTS.googleQuic)),
    );
    expect(quicFrames.length).toBe(2);
    const quicInit = extractQuicCryptoPayload(quicFrames[0]!.l7);
    const quicHs = extractQuicCryptoPayload(quicFrames[1]!.l7);
    expect(quicInit.version).toBe(0x00000001);
    expect(quicInit.packetType).toBe(0);
    expect(quicHs.version).toBe(0x00000001);
    expect(quicHs.packetType).toBe(2);
    const quicCh = parseClientHello(quicInit.cryptoData);
    const quicSh = parseServerHello(quicHs.cryptoData);
    expect(quicCh.sni).toBe('quic.google.example');
    expect(quicCh.supportedGroups).toContain(0x11ec);
    expect(quicCh.keyShareGroups).toContain(0x11ec);
    expect(quicCh.supportedVersions).toContain(0x0304);
    expect(quicSh.cipherSuite).toBe(0x1301);
    expect(quicSh.supportedVersion).toBe(0x0304);
    expect(quicSh.keyShareGroup).toBe(0x11ec);
    expect(quicSh.legacySessionIdEcho).toEqual(quicCh.legacySessionId);

    // 3. Classical TLS 1.2 ECDHE (AS16509 AWS & AS54113 Fastly)
    const awsClientTls = frames.filter(
      (f) =>
        ipToString(f.dstIp) === ipToString(SHOWCASE_HOSTS.awsClassical) &&
        f.l7.length > 0 &&
        f.l7[0] === 0x16,
    );
    const awsServerTls = frames.filter(
      (f) =>
        ipToString(f.srcIp) === ipToString(SHOWCASE_HOSTS.awsClassical) &&
        f.l7.length > 0 &&
        f.l7[0] === 0x16,
    );
    const fastlyClientTls = frames.filter(
      (f) =>
        ipToString(f.dstIp) === ipToString(SHOWCASE_HOSTS.fastlyClassical) &&
        f.l7.length > 0 &&
        f.l7[0] === 0x16,
    );
    const fastlyServerTls = frames.filter(
      (f) =>
        ipToString(f.srcIp) === ipToString(SHOWCASE_HOSTS.fastlyClassical) &&
        f.l7.length > 0 &&
        f.l7[0] === 0x16,
    );
    expect(awsClientTls.length).toBe(1);
    expect(awsServerTls.length).toBe(1);
    expect(fastlyClientTls.length).toBe(1);
    expect(fastlyServerTls.length).toBe(1);
    const awsCh = parseClientHello(parseTlsRecord(awsClientTls[0]!.l7).fragment);
    const awsSh = parseServerHello(parseTlsRecord(awsServerTls[0]!.l7).fragment);
    const fastlyCh = parseClientHello(parseTlsRecord(fastlyClientTls[0]!.l7).fragment);
    const fastlySh = parseServerHello(parseTlsRecord(fastlyServerTls[0]!.l7).fragment);
    expect(awsCh.supportedGroups).toContain(0x11ec);
    expect(awsSh.cipherSuite).toBe(0xc02f);
    expect(awsSh.supportedVersion).toBeUndefined();
    expect(fastlyCh.supportedGroups).not.toContain(0x11ec);
    expect(fastlySh.cipherSuite).toBe(0xc02f);
    expect(fastlySh.supportedVersion).toBeUndefined();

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
