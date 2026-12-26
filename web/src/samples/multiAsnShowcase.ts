import {
  BASE_TS_SEC,
  IP_PROTO_TCP,
  IP_PROTO_UDP,
  TCP_FLAG_ACK,
  TCP_FLAG_FIN,
  TCP_FLAG_PSH,
  TCP_FLAG_SYN,
  buildDnsQueryPayload,
  buildEthernetIpv4Frame,
  buildTcpSegment,
  buildUdpSegment,
  type Ipv4Address,
  type MacAddress,
  type SamplePacket,
} from './frames.ts';

const encoder = new TextEncoder();
const TCP_FLAG_RST = 0x04;

// Distinct ASN / subnet IPv4 endpoints matching web/src/asn/builtinTable.ts.
export const SHOWCASE_HOSTS = {
  clientLanA: [10, 24, 8, 15] as Ipv4Address, // RFC1918 Enterprise LAN
  clientLanB: [10, 24, 8, 42] as Ipv4Address, // RFC1918 Enterprise LAN
  cloudflarePqc: [104, 16, 132, 229] as Ipv4Address, // AS13335 Cloudflare, Inc.
  googleQuic: [142, 250, 190, 78] as Ipv4Address, // AS15169 Google LLC
  awsClassical: [52, 16, 10, 20] as Ipv4Address, // AS16509 Amazon.com, Inc. (52.0.0.0/11)
  fastlyClassical: [151, 101, 65, 69] as Ipv4Address, // AS54113 Fastly, Inc.
  quad9Dns: [9, 9, 9, 9] as Ipv4Address, // AS19281 Quad9
  akamaiLegacy: [23, 45, 67, 89] as Ipv4Address, // AS20940 Akamai Technologies, Inc.
} as const;

export const SHOWCASE_SCENARIO_HIGHLIGHTS: readonly string[] = [
  'PQC X25519MLKEM768 TLS 1.3 handshake (PQC_PROTECTED, AS13335)',
  'QUIC v1 Initial/Handshake traffic (AS15169)',
  'Classical TLS 1.2 ECDHE flows (PQC_OFFERED_CLASSICAL_SELECTED & CLASSICAL_HNDL_EXPOSED, AS16509/AS54113)',
  'DNS high-entropy tunnelling query + NXDOMAIN anomaly (AS19281)',
  'Weak TLS 1.0 RSA-KEX + TCP retransmission & RST burst (WEAK_OR_DEPRECATED, AS20940)',
];

export const SHOWCASE_PACKET_COUNT = 36;

interface HostEndpoint {
  readonly ip: Ipv4Address;
  readonly mac: MacAddress;
}

const ENDPOINTS = {
  clientA: { ip: SHOWCASE_HOSTS.clientLanA, mac: [0x02, 0x10, 0x24, 0x08, 0x00, 0x15] as MacAddress },
  clientB: { ip: SHOWCASE_HOSTS.clientLanB, mac: [0x02, 0x10, 0x24, 0x08, 0x00, 0x42] as MacAddress },
  cloudflare: { ip: SHOWCASE_HOSTS.cloudflarePqc, mac: [0x02, 0x13, 0x33, 0x05, 0x00, 0x01] as MacAddress },
  google: { ip: SHOWCASE_HOSTS.googleQuic, mac: [0x02, 0x15, 0x16, 0x09, 0x00, 0x01] as MacAddress },
  aws: { ip: SHOWCASE_HOSTS.awsClassical, mac: [0x02, 0x16, 0x50, 0x09, 0x00, 0x01] as MacAddress },
  fastly: { ip: SHOWCASE_HOSTS.fastlyClassical, mac: [0x02, 0x54, 0x11, 0x03, 0x00, 0x01] as MacAddress },
  quad9: { ip: SHOWCASE_HOSTS.quad9Dns, mac: [0x02, 0x19, 0x28, 0x01, 0x00, 0x09] as MacAddress },
  akamai: { ip: SHOWCASE_HOSTS.akamaiLegacy, mac: [0x02, 0x20, 0x94, 0x00, 0x00, 0x01] as MacAddress },
} as const;

// TLS wire constants matching src/tls/types.blood & src/tls/pqc.blood.
const TLS_CONTENT_HANDSHAKE = 0x16;
const TLS_CONTENT_APP_DATA = 0x17;
const TLS_VER_1_0 = 0x0301;
const TLS_VER_1_2 = 0x0303;
const TLS_VER_1_3 = 0x0304;
const TLS_HS_CLIENT_HELLO = 0x01;
const TLS_HS_SERVER_HELLO = 0x02;

const EXT_SERVER_NAME = 0x0000;
const EXT_SUPPORTED_GROUPS = 0x000a;
const EXT_SIGNATURE_ALGORITHMS = 0x000d;
const EXT_ALPN = 0x0010;
const EXT_SUPPORTED_VERSIONS = 0x002b;
const EXT_KEY_SHARE = 0x0033;

const KEM_X25519_MLKEM768 = 0x11ec;
const GROUP_X25519 = 0x001d;
const GROUP_SECP256R1 = 0x0017;
const SIG_MLDSA65 = 0x0905;
const SIG_ECDSA_SECP256R1_SHA256 = 0x0403;
const SIG_RSA_PSS_RSAE_SHA256 = 0x0804;

const CS_TLS_AES_128_GCM_SHA256 = 0x1301;
const CS_TLS_AES_256_GCM_SHA384 = 0x1302;
const CS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 = 0xc02f;
const CS_TLS_RSA_WITH_AES_128_CBC_SHA = 0x002f;

function deterministicBytes(length: number, seed: number): Uint8Array {
  const out = new Uint8Array(length);
  for (let i = 0; i < length; i++) {
    out[i] = (seed + i * 31) & 0xff;
  }
  return out;
}

function concatBytes(parts: readonly Uint8Array[]): Uint8Array {
  const total = parts.reduce((acc, p) => acc + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function u16Be(val: number): Uint8Array {
  return new Uint8Array([(val >>> 8) & 0xff, val & 0xff]);
}

function u16List(values: readonly number[]): Uint8Array {
  const out = new Uint8Array(values.length * 2);
  for (let i = 0; i < values.length; i++) {
    out[i * 2] = (values[i]! >>> 8) & 0xff;
    out[i * 2 + 1] = values[i]! & 0xff;
  }
  return out;
}

function withU16Length(body: Uint8Array): Uint8Array {
  return concatBytes([u16Be(body.length), body]);
}

function buildTlsExtension(extType: number, body: Uint8Array): Uint8Array {
  return concatBytes([u16Be(extType), u16Be(body.length), body]);
}

function buildSniExt(hostname: string): Uint8Array {
  const hostBytes = encoder.encode(hostname);
  const entry = concatBytes([new Uint8Array([0x00]), u16Be(hostBytes.length), hostBytes]);
  return buildTlsExtension(EXT_SERVER_NAME, withU16Length(entry));
}

function buildGroupsExt(groups: readonly number[]): Uint8Array {
  return buildTlsExtension(EXT_SUPPORTED_GROUPS, withU16Length(u16List(groups)));
}

function buildSigAlgsExt(algs: readonly number[]): Uint8Array {
  return buildTlsExtension(EXT_SIGNATURE_ALGORITHMS, withU16Length(u16List(algs)));
}

function buildAlpnExt(protos: readonly string[]): Uint8Array {
  const parts = protos.map((p) => {
    const b = encoder.encode(p);
    return concatBytes([new Uint8Array([b.length]), b]);
  });
  return buildTlsExtension(EXT_ALPN, withU16Length(concatBytes(parts)));
}

function buildClientVersionsExt(versions: readonly number[]): Uint8Array {
  const list = u16List(versions);
  return buildTlsExtension(EXT_SUPPORTED_VERSIONS, concatBytes([new Uint8Array([list.length]), list]));
}

function buildServerVersionExt(version: number): Uint8Array {
  return buildTlsExtension(EXT_SUPPORTED_VERSIONS, u16Be(version));
}

function buildClientKeyShareExt(group: number, keyExchange: Uint8Array): Uint8Array {
  const entry = concatBytes([u16Be(group), u16Be(keyExchange.length), keyExchange]);
  return buildTlsExtension(EXT_KEY_SHARE, withU16Length(entry));
}

function buildServerKeyShareExt(group: number, keyExchange: Uint8Array): Uint8Array {
  return buildTlsExtension(EXT_KEY_SHARE, concatBytes([u16Be(group), u16Be(keyExchange.length), keyExchange]));
}

function wrapTlsRecord(contentType: number, recordVersion: number, payload: Uint8Array): Uint8Array {
  return concatBytes([new Uint8Array([contentType]), u16Be(recordVersion), u16Be(payload.length), payload]);
}

function wrapTlsHandshake(msgType: number, body: Uint8Array): Uint8Array {
  const len = body.length;
  return concatBytes([new Uint8Array([msgType, (len >>> 16) & 0xff, (len >>> 8) & 0xff, len & 0xff]), body]);
}

function buildClientHello(
  legacyVersion: number,
  seed: number,
  sessionId: Uint8Array,
  cipherSuites: readonly number[],
  extensions: readonly Uint8Array[],
): Uint8Array {
  const random = deterministicBytes(32, seed);
  const csBytes = u16List(cipherSuites);
  const extBlock = concatBytes(extensions);
  return wrapTlsHandshake(
    TLS_HS_CLIENT_HELLO,
    concatBytes([
      u16Be(legacyVersion),
      random,
      new Uint8Array([sessionId.length]),
      sessionId,
      u16Be(csBytes.length),
      csBytes,
      new Uint8Array([1, 0]),
      u16Be(extBlock.length),
      extBlock,
    ]),
  );
}

function buildServerHello(
  legacyVersion: number,
  seed: number,
  sessionIdEcho: Uint8Array,
  cipherSuite: number,
  extensions: readonly Uint8Array[],
): Uint8Array {
  const random = deterministicBytes(32, seed);
  const extBlock = concatBytes(extensions);
  return wrapTlsHandshake(
    TLS_HS_SERVER_HELLO,
    concatBytes([
      u16Be(legacyVersion),
      random,
      new Uint8Array([sessionIdEcho.length]),
      sessionIdEcho,
      u16Be(cipherSuite),
      new Uint8Array([0]),
      ...(extensions.length > 0 ? [u16Be(extBlock.length), extBlock] : []),
    ]),
  );
}

function buildQuicLongHeaderPacket(
  packetType: 'initial' | 'handshake',
  dcid: Uint8Array,
  scid: Uint8Array,
  cryptoData: Uint8Array,
  padToLen?: number,
): Uint8Array {
  const firstByte = packetType === 'initial' ? 0xc1 : 0xe1;
  const version = new Uint8Array([0x00, 0x00, 0x00, 0x01]);
  const lenBytes =
    cryptoData.length < 64
      ? new Uint8Array([cryptoData.length])
      : new Uint8Array([0x40 | ((cryptoData.length >>> 8) & 0x3f), cryptoData.length & 0xff]);
  const cryptoFrame = concatBytes([new Uint8Array([0x06, 0x00]), lenBytes, cryptoData]);
  const pnBytes = new Uint8Array([0x00, 0x01]);
  const minPayloadLen = pnBytes.length + cryptoFrame.length;
  const headerPrefix = concatBytes([
    new Uint8Array([firstByte]),
    version,
    new Uint8Array([dcid.length]),
    dcid,
    new Uint8Array([scid.length]),
    scid,
    ...(packetType === 'initial' ? [new Uint8Array([0x00])] : []),
  ]);
  const targetTotal = padToLen ?? headerPrefix.length + 2 + minPayloadLen;
  const payloadLen = Math.max(minPayloadLen, targetTotal - headerPrefix.length - 2);
  const payloadLenVarint = new Uint8Array([0x40 | ((payloadLen >>> 8) & 0x3f), payloadLen & 0xff]);
  return concatBytes([headerPrefix, payloadLenVarint, pnBytes, cryptoFrame, new Uint8Array(payloadLen - minPayloadLen)]);
}

function buildNxdomainDnsResponse(query: Uint8Array): Uint8Array {
  const resp = new Uint8Array(query);
  resp[2] = 0x81;
  resp[3] = 0x83;
  return resp;
}

class ShowcaseBuilder {
  private readonly packets: SamplePacket[] = [];
  private tsUsecOffset = 1_000;
  private ipId = 0x1000;

  private nextTimestamp(): { tsSec: number; tsUsec: number } {
    const totalUsec = this.tsUsecOffset;
    this.tsUsecOffset += 4_250;
    return { tsSec: BASE_TS_SEC + Math.floor(totalUsec / 1_000_000), tsUsec: totalUsec % 1_000_000 };
  }

  pushUdp(src: HostEndpoint, dst: HostEndpoint, srcPort: number, dstPort: number, payload: Uint8Array): void {
    const ts = this.nextTimestamp();
    this.packets.push({
      ...ts,
      frame: buildEthernetIpv4Frame({
        srcMac: src.mac,
        dstMac: dst.mac,
        srcIp: src.ip,
        dstIp: dst.ip,
        protocol: IP_PROTO_UDP,
        identification: this.ipId++,
        payload: buildUdpSegment({ srcPort, dstPort, srcIp: src.ip, dstIp: dst.ip, payload }),
      }),
    });
  }

  pushTcp(
    src: HostEndpoint,
    dst: HostEndpoint,
    srcPort: number,
    dstPort: number,
    seq: number,
    ack: number,
    flags: number,
    payload?: Uint8Array,
  ): void {
    const ts = this.nextTimestamp();
    this.packets.push({
      ...ts,
      frame: buildEthernetIpv4Frame({
        srcMac: src.mac,
        dstMac: dst.mac,
        srcIp: src.ip,
        dstIp: dst.ip,
        protocol: IP_PROTO_TCP,
        identification: this.ipId++,
        payload: buildTcpSegment({ srcPort, dstPort, seq, ack, flags, srcIp: src.ip, dstIp: dst.ip, payload }),
      }),
    });
  }

  addTcpHandshake(
    client: HostEndpoint,
    server: HostEndpoint,
    cPort: number,
    sPort: number,
    cSeq0: number,
    sSeq0: number,
  ): { clientSeq: number; serverSeq: number } {
    this.pushTcp(client, server, cPort, sPort, cSeq0, 0, TCP_FLAG_SYN);
    this.pushTcp(server, client, sPort, cPort, sSeq0, cSeq0 + 1, TCP_FLAG_SYN | TCP_FLAG_ACK);
    this.pushTcp(client, server, cPort, sPort, cSeq0 + 1, sSeq0 + 1, TCP_FLAG_ACK);
    return { clientSeq: cSeq0 + 1, serverSeq: sSeq0 + 1 };
  }

  addTcpTeardown(
    client: HostEndpoint,
    server: HostEndpoint,
    cPort: number,
    sPort: number,
    cSeq: number,
    sSeq: number,
  ): void {
    this.pushTcp(client, server, cPort, sPort, cSeq, sSeq, TCP_FLAG_FIN | TCP_FLAG_ACK);
    this.pushTcp(server, client, sPort, cPort, sSeq, cSeq + 1, TCP_FLAG_FIN | TCP_FLAG_ACK);
  }

  build(): SamplePacket[] {
    return this.packets;
  }
}

/**
 * Synthesizes a deterministic 36-packet multi-ASN showcase capture containing:
 * 1. PQC X25519MLKEM768 TLS 1.3 handshake (`PQC_PROTECTED`, AS13335)
 * 2. QUIC v1 Initial + Handshake exchange (AS15169)
 * 3. Classical TLS 1.2 ECDHE (`PQC_OFFERED_CLASSICAL_SELECTED`, AS16509)
 * 4. Classical TLS 1.2 ECDHE (`CLASSICAL_HNDL_EXPOSED`, AS54113)
 * 5. DNS high-entropy tunnelling + NXDOMAIN anomaly (AS19281)
 * 6. Weak TLS 1.0 RSA-KEX + TCP retransmission & RST burst (`WEAK_OR_DEPRECATED`, AS20940)
 */
export function createMultiAsnShowcasePackets(): SamplePacket[] {
  const b = new ShowcaseBuilder();

  // 1. PQC X25519MLKEM768 TLS 1.3 handshake (AS13335 Cloudflare)
  {
    const cPort = 54100;
    const sessionId = deterministicBytes(16, 0x18);
    let { clientSeq, serverSeq } = b.addTcpHandshake(ENDPOINTS.clientA, ENDPOINTS.cloudflare, cPort, 443, 10_000, 20_000);
    const ch = wrapTlsRecord(
      TLS_CONTENT_HANDSHAKE,
      TLS_VER_1_0,
      buildClientHello(TLS_VER_1_2, 0x11, sessionId, [CS_TLS_AES_128_GCM_SHA256, CS_TLS_AES_256_GCM_SHA384], [
        buildSniExt('pqc.cloudflare.example'),
        buildGroupsExt([KEM_X25519_MLKEM768, GROUP_X25519, GROUP_SECP256R1]),
        buildSigAlgsExt([SIG_MLDSA65, SIG_ECDSA_SECP256R1_SHA256, SIG_RSA_PSS_RSAE_SHA256]),
        buildAlpnExt(['h2', 'http/1.1']),
        buildClientVersionsExt([TLS_VER_1_3, TLS_VER_1_2]),
        buildClientKeyShareExt(KEM_X25519_MLKEM768, deterministicBytes(64, 0x31)),
      ]),
    );
    b.pushTcp(ENDPOINTS.clientA, ENDPOINTS.cloudflare, cPort, 443, clientSeq, serverSeq, TCP_FLAG_PSH | TCP_FLAG_ACK, ch);
    clientSeq += ch.length;

    const sh = wrapTlsRecord(
      TLS_CONTENT_HANDSHAKE,
      TLS_VER_1_2,
      buildServerHello(TLS_VER_1_2, 0x18, sessionId, CS_TLS_AES_128_GCM_SHA256, [
        buildServerVersionExt(TLS_VER_1_3),
        buildServerKeyShareExt(KEM_X25519_MLKEM768, deterministicBytes(64, 0x41)),
      ]),
    );
    b.pushTcp(ENDPOINTS.cloudflare, ENDPOINTS.clientA, 443, cPort, serverSeq, clientSeq, TCP_FLAG_PSH | TCP_FLAG_ACK, sh);
    serverSeq += sh.length;

    const appReq = wrapTlsRecord(TLS_CONTENT_APP_DATA, TLS_VER_1_2, deterministicBytes(32, 0x51));
    b.pushTcp(ENDPOINTS.clientA, ENDPOINTS.cloudflare, cPort, 443, clientSeq, serverSeq, TCP_FLAG_PSH | TCP_FLAG_ACK, appReq);
    clientSeq += appReq.length;

    const appRes = wrapTlsRecord(TLS_CONTENT_APP_DATA, TLS_VER_1_2, deterministicBytes(48, 0x61));
    b.pushTcp(ENDPOINTS.cloudflare, ENDPOINTS.clientA, 443, cPort, serverSeq, clientSeq, TCP_FLAG_PSH | TCP_FLAG_ACK, appRes);
    serverSeq += appRes.length;
    b.addTcpTeardown(ENDPOINTS.clientA, ENDPOINTS.cloudflare, cPort, 443, clientSeq, serverSeq);
  }

  // 2. QUIC v1 Initial + Handshake traffic (AS15169 Google)
  {
    const clientCid = deterministicBytes(8, 0x71);
    const serverCid = deterministicBytes(8, 0x81);
    const sessionId = deterministicBytes(16, 0x28);
    const quicCh = buildClientHello(TLS_VER_1_2, 0x21, sessionId, [CS_TLS_AES_128_GCM_SHA256, CS_TLS_AES_256_GCM_SHA384], [
      buildSniExt('quic.google.example'),
      buildGroupsExt([KEM_X25519_MLKEM768, GROUP_X25519]),
      buildAlpnExt(['h3']),
      buildClientVersionsExt([TLS_VER_1_3]),
      buildClientKeyShareExt(KEM_X25519_MLKEM768, deterministicBytes(48, 0x75)),
    ]);
    b.pushUdp(
      ENDPOINTS.clientA,
      ENDPOINTS.google,
      55200,
      443,
      buildQuicLongHeaderPacket('initial', serverCid, clientCid, quicCh, 1200),
    );

    const quicSh = buildServerHello(TLS_VER_1_2, 0x28, sessionId, CS_TLS_AES_128_GCM_SHA256, [
      buildServerVersionExt(TLS_VER_1_3),
      buildServerKeyShareExt(KEM_X25519_MLKEM768, deterministicBytes(48, 0x85)),
    ]);
    b.pushUdp(
      ENDPOINTS.google,
      ENDPOINTS.clientA,
      443,
      55200,
      buildQuicLongHeaderPacket('handshake', clientCid, serverCid, quicSh),
    );
  }

  // 3. Classical TLS 1.2 ECDHE with PQC offered (PQC_OFFERED_CLASSICAL_SELECTED, AS16509 AWS)
  {
    const cPort = 56100;
    const sessionId = deterministicBytes(16, 0x38);
    let { clientSeq, serverSeq } = b.addTcpHandshake(ENDPOINTS.clientB, ENDPOINTS.aws, cPort, 443, 30_000, 40_000);
    const ch = wrapTlsRecord(
      TLS_CONTENT_HANDSHAKE,
      TLS_VER_1_0,
      buildClientHello(TLS_VER_1_2, 0x31, sessionId, [CS_TLS_AES_128_GCM_SHA256, CS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256], [
        buildSniExt('api.aws.example'),
        buildGroupsExt([KEM_X25519_MLKEM768, GROUP_X25519, GROUP_SECP256R1]),
        buildSigAlgsExt([SIG_ECDSA_SECP256R1_SHA256, SIG_RSA_PSS_RSAE_SHA256]),
        buildClientVersionsExt([TLS_VER_1_3, TLS_VER_1_2]),
      ]),
    );
    b.pushTcp(ENDPOINTS.clientB, ENDPOINTS.aws, cPort, 443, clientSeq, serverSeq, TCP_FLAG_PSH | TCP_FLAG_ACK, ch);
    clientSeq += ch.length;

    const sh = wrapTlsRecord(
      TLS_CONTENT_HANDSHAKE,
      TLS_VER_1_2,
      buildServerHello(TLS_VER_1_2, 0x38, deterministicBytes(16, 0x39), CS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, []),
    );
    b.pushTcp(ENDPOINTS.aws, ENDPOINTS.clientB, 443, cPort, serverSeq, clientSeq, TCP_FLAG_PSH | TCP_FLAG_ACK, sh);
    serverSeq += sh.length;
    b.addTcpTeardown(ENDPOINTS.clientB, ENDPOINTS.aws, cPort, 443, clientSeq, serverSeq);
  }

  // 4. Classical TLS 1.2 ECDHE without PQC offered (CLASSICAL_HNDL_EXPOSED, AS54113 Fastly)
  {
    const cPort = 56200;
    const sessionId = deterministicBytes(16, 0x48);
    let { clientSeq, serverSeq } = b.addTcpHandshake(ENDPOINTS.clientB, ENDPOINTS.fastly, cPort, 443, 50_000, 60_000);
    const ch = wrapTlsRecord(
      TLS_CONTENT_HANDSHAKE,
      TLS_VER_1_0,
      buildClientHello(TLS_VER_1_2, 0x41, sessionId, [CS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256], [
        buildSniExt('cdn.fastly.example'),
        buildGroupsExt([GROUP_X25519, GROUP_SECP256R1]),
        buildSigAlgsExt([SIG_ECDSA_SECP256R1_SHA256, SIG_RSA_PSS_RSAE_SHA256]),
      ]),
    );
    b.pushTcp(ENDPOINTS.clientB, ENDPOINTS.fastly, cPort, 443, clientSeq, serverSeq, TCP_FLAG_PSH | TCP_FLAG_ACK, ch);
    clientSeq += ch.length;

    const sh = wrapTlsRecord(
      TLS_CONTENT_HANDSHAKE,
      TLS_VER_1_2,
      buildServerHello(TLS_VER_1_2, 0x48, deterministicBytes(16, 0x49), CS_TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, []),
    );
    b.pushTcp(ENDPOINTS.fastly, ENDPOINTS.clientB, 443, cPort, serverSeq, clientSeq, TCP_FLAG_PSH | TCP_FLAG_ACK, sh);
    serverSeq += sh.length;
    b.addTcpTeardown(ENDPOINTS.clientB, ENDPOINTS.fastly, cPort, 443, clientSeq, serverSeq);
  }

  // 5. DNS anomaly: high-entropy tunnelling query + NXDOMAIN response (AS19281 Quad9)
  {
    const dnsQuery = buildDnsQueryPayload(0x9e42, 'k9m2p7q4x8z1v5n3w6r0t2y8b4c7f1.exfil.example.test');
    b.pushUdp(ENDPOINTS.clientB, ENDPOINTS.quad9, 53410, 53, dnsQuery);
    b.pushUdp(ENDPOINTS.quad9, ENDPOINTS.clientB, 53, 53410, buildNxdomainDnsResponse(dnsQuery));
  }

  // 6. Weak TLS 1.0 RSA-KEX + TCP retransmission & RST burst (WEAK_OR_DEPRECATED, AS20940 Akamai)
  {
    const cPort = 57300;
    const sessionId = deterministicBytes(16, 0x58);
    let { clientSeq, serverSeq } = b.addTcpHandshake(ENDPOINTS.clientA, ENDPOINTS.akamai, cPort, 443, 70_000, 80_000);
    const weakCh = wrapTlsRecord(
      TLS_CONTENT_HANDSHAKE,
      TLS_VER_1_0,
      buildClientHello(TLS_VER_1_0, 0x51, sessionId, [CS_TLS_RSA_WITH_AES_128_CBC_SHA], [buildSniExt('legacy.akamai.example')]),
    );
    b.pushTcp(ENDPOINTS.clientA, ENDPOINTS.akamai, cPort, 443, clientSeq, serverSeq, TCP_FLAG_PSH | TCP_FLAG_ACK, weakCh);
    b.pushTcp(ENDPOINTS.clientA, ENDPOINTS.akamai, cPort, 443, clientSeq, serverSeq, TCP_FLAG_PSH | TCP_FLAG_ACK, weakCh);
    clientSeq += weakCh.length;

    const weakSh = wrapTlsRecord(
      TLS_CONTENT_HANDSHAKE,
      TLS_VER_1_0,
      buildServerHello(TLS_VER_1_0, 0x58, deterministicBytes(16, 0x59), CS_TLS_RSA_WITH_AES_128_CBC_SHA, []),
    );
    b.pushTcp(ENDPOINTS.akamai, ENDPOINTS.clientA, 443, cPort, serverSeq, clientSeq, TCP_FLAG_PSH | TCP_FLAG_ACK, weakSh);
    serverSeq += weakSh.length;

    for (let i = 0; i < 3; i++) {
      b.pushTcp(ENDPOINTS.akamai, ENDPOINTS.clientA, 443, cPort, serverSeq, clientSeq, TCP_FLAG_RST | TCP_FLAG_ACK);
    }
  }

  return b.build();
}
