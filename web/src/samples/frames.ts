const encoder = new TextEncoder();

export type MacAddress = readonly [number, number, number, number, number, number];
export type Ipv4Address = readonly [number, number, number, number];

export interface SamplePacket {
  readonly tsSec: number;
  readonly tsUsec: number;
  readonly frame: Uint8Array;
  readonly origLen?: number;
}

export const CLIENT_MAC: MacAddress = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
export const DNS_SERVER_MAC: MacAddress = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
export const HTTP_SERVER_MAC: MacAddress = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];

// RFC 5737 documentation-only IPv4 addresses (TEST-NET-1, TEST-NET-2, TEST-NET-3).
export const CLIENT_IP: Ipv4Address = [192, 0, 2, 10];
export const DNS_SERVER_IP: Ipv4Address = [198, 51, 100, 53];
export const HTTP_SERVER_IP: Ipv4Address = [203, 0, 113, 80];

// Fixed deterministic base timestamp: 2023-11-14T22:13:20Z.
export const BASE_TS_SEC = 1_700_000_000;

export const ETHERNET_TYPE_IPV4 = 0x0800;
export const IP_PROTO_TCP = 6;
export const IP_PROTO_UDP = 17;

export const TCP_FLAG_FIN = 0x01;
export const TCP_FLAG_SYN = 0x02;
export const TCP_FLAG_ACK = 0x10;
export const TCP_FLAG_PSH = 0x08;

/** Computes the RFC 1071 16-bit one's complement internet checksum. */
export function computeInternetChecksum(data: Uint8Array): number {
  let sum = 0;
  for (let i = 0; i + 1 < data.length; i += 2) {
    sum += (data[i]! << 8) | data[i + 1]!;
  }
  if (data.length % 2 === 1) {
    sum += data[data.length - 1]! << 8;
  }
  while (sum >>> 16 !== 0) {
    sum = (sum & 0xffff) + (sum >>> 16);
  }
  return (~sum) & 0xffff;
}

/** Computes the IPv4 header checksum over a 20+ byte IPv4 header (with checksum bytes zeroed). */
export function computeIpv4Checksum(ipv4Header: Uint8Array): number {
  const copy = new Uint8Array(ipv4Header);
  copy[10] = 0;
  copy[11] = 0;
  return computeInternetChecksum(copy);
}

/** Computes the TCP/UDP checksum including the IPv4 pseudo-header. */
export function computeTransportChecksum(
  srcIp: Ipv4Address,
  dstIp: Ipv4Address,
  protocol: number,
  segment: Uint8Array,
): number {
  const pseudoAndSegment = new Uint8Array(12 + segment.length);
  pseudoAndSegment.set(srcIp, 0);
  pseudoAndSegment.set(dstIp, 4);
  pseudoAndSegment[8] = 0;
  pseudoAndSegment[9] = protocol;
  const view = new DataView(pseudoAndSegment.buffer);
  view.setUint16(10, segment.length, false);
  pseudoAndSegment.set(segment, 12);

  const checksumOffset = protocol === IP_PROTO_TCP ? 12 + 16 : 12 + 6;
  pseudoAndSegment[checksumOffset] = 0;
  pseudoAndSegment[checksumOffset + 1] = 0;

  const checksum = computeInternetChecksum(pseudoAndSegment);
  return protocol === IP_PROTO_UDP && checksum === 0 ? 0xffff : checksum;
}

export interface EthernetIpv4Options {
  readonly srcMac: MacAddress;
  readonly dstMac: MacAddress;
  readonly srcIp: Ipv4Address;
  readonly dstIp: Ipv4Address;
  readonly protocol: number;
  readonly identification: number;
  readonly ttl?: number;
  readonly payload: Uint8Array;
}

/** Builds an Ethernet II + IPv4 frame with a valid IPv4 header checksum. */
export function buildEthernetIpv4Frame(opts: EthernetIpv4Options): Uint8Array {
  const ethLen = 14;
  const ipLen = 20;
  const totalIpLen = ipLen + opts.payload.length;
  const frame = new Uint8Array(ethLen + totalIpLen);
  const view = new DataView(frame.buffer);

  // Ethernet II header
  frame.set(opts.dstMac, 0);
  frame.set(opts.srcMac, 6);
  view.setUint16(12, ETHERNET_TYPE_IPV4, false);

  // IPv4 header
  frame[ethLen + 0] = 0x45; // Version 4, IHL 5 (20 bytes)
  frame[ethLen + 1] = 0x00; // DSCP / ECN
  view.setUint16(ethLen + 2, totalIpLen, false);
  view.setUint16(ethLen + 4, opts.identification, false);
  view.setUint16(ethLen + 6, 0x4000, false); // Don't Fragment
  frame[ethLen + 8] = opts.ttl ?? 64;
  frame[ethLen + 9] = opts.protocol;
  view.setUint16(ethLen + 10, 0, false);
  frame.set(opts.srcIp, ethLen + 12);
  frame.set(opts.dstIp, ethLen + 16);

  const checksum = computeIpv4Checksum(frame.subarray(ethLen, ethLen + ipLen));
  view.setUint16(ethLen + 10, checksum, false);

  frame.set(opts.payload, ethLen + ipLen);
  return frame;
}

export interface UdpSegmentOptions {
  readonly srcPort: number;
  readonly dstPort: number;
  readonly srcIp: Ipv4Address;
  readonly dstIp: Ipv4Address;
  readonly payload: Uint8Array;
}

/** Builds a UDP segment with a valid pseudo-header checksum. */
export function buildUdpSegment(opts: UdpSegmentOptions): Uint8Array {
  const segment = new Uint8Array(8 + opts.payload.length);
  const view = new DataView(segment.buffer);
  view.setUint16(0, opts.srcPort, false);
  view.setUint16(2, opts.dstPort, false);
  view.setUint16(4, segment.length, false);
  view.setUint16(6, 0, false);
  segment.set(opts.payload, 8);

  const checksum = computeTransportChecksum(opts.srcIp, opts.dstIp, IP_PROTO_UDP, segment);
  view.setUint16(6, checksum, false);
  return segment;
}

export interface TcpSegmentOptions {
  readonly srcPort: number;
  readonly dstPort: number;
  readonly seq: number;
  readonly ack: number;
  readonly flags: number;
  readonly window?: number;
  readonly srcIp: Ipv4Address;
  readonly dstIp: Ipv4Address;
  readonly payload?: Uint8Array;
}

/** Builds a TCP segment with a valid pseudo-header checksum. */
export function buildTcpSegment(opts: TcpSegmentOptions): Uint8Array {
  const payload = opts.payload ?? new Uint8Array(0);
  const segment = new Uint8Array(20 + payload.length);
  const view = new DataView(segment.buffer);

  view.setUint16(0, opts.srcPort, false);
  view.setUint16(2, opts.dstPort, false);
  view.setUint32(4, opts.seq >>> 0, false);
  view.setUint32(8, opts.ack >>> 0, false);
  segment[12] = 0x50; // Data offset: 5 * 4 = 20 bytes
  segment[13] = opts.flags & 0xff;
  view.setUint16(14, opts.window ?? 65535, false);
  view.setUint16(16, 0, false);
  view.setUint16(18, 0, false);
  segment.set(payload, 20);

  const checksum = computeTransportChecksum(opts.srcIp, opts.dstIp, IP_PROTO_TCP, segment);
  view.setUint16(16, checksum, false);
  return segment;
}

function encodeDnsName(name: string): Uint8Array {
  const labels = name.split('.').filter((label) => label.length > 0);
  const encodedParts = labels.map((label) => encoder.encode(label));
  const totalLen = encodedParts.reduce((acc, part) => acc + 1 + part.length, 1);
  const out = new Uint8Array(totalLen);
  let offset = 0;
  for (const part of encodedParts) {
    out[offset++] = part.length;
    out.set(part, offset);
    offset += part.length;
  }
  out[offset] = 0;
  return out;
}

/** Builds a deterministic DNS standard A-record query payload. */
export function buildDnsQueryPayload(id: number, qname: string): Uint8Array {
  const encodedName = encodeDnsName(qname);
  const out = new Uint8Array(12 + encodedName.length + 4);
  const view = new DataView(out.buffer);
  view.setUint16(0, id, false);
  view.setUint16(2, 0x0100, false); // Standard query, recursion desired
  view.setUint16(4, 1, false); // QDCOUNT = 1
  out.set(encodedName, 12);
  const qOffset = 12 + encodedName.length;
  view.setUint16(qOffset, 1, false); // QTYPE = A
  view.setUint16(qOffset + 2, 1, false); // QCLASS = IN
  return out;
}

/** Builds a deterministic DNS standard A-record response payload. */
export function buildDnsResponsePayload(
  id: number,
  qname: string,
  answerIp: Ipv4Address,
  ttl = 300,
): Uint8Array {
  const encodedName = encodeDnsName(qname);
  const qLen = encodedName.length + 4;
  const aLen = 16; // 2 (ptr) + 2 (type) + 2 (class) + 4 (ttl) + 2 (rdlen) + 4 (rdata)
  const out = new Uint8Array(12 + qLen + aLen);
  const view = new DataView(out.buffer);

  view.setUint16(0, id, false);
  view.setUint16(2, 0x8180, false); // Response, RD=1, RA=1
  view.setUint16(4, 1, false); // QDCOUNT = 1
  view.setUint16(6, 1, false); // ANCOUNT = 1
  out.set(encodedName, 12);

  const qOffset = 12 + encodedName.length;
  view.setUint16(qOffset, 1, false); // QTYPE = A
  view.setUint16(qOffset + 2, 1, false); // QCLASS = IN

  const aOffset = 12 + qLen;
  view.setUint16(aOffset, 0xc00c, false); // Name pointer to offset 12
  view.setUint16(aOffset + 2, 1, false); // TYPE = A
  view.setUint16(aOffset + 4, 1, false); // CLASS = IN
  view.setUint32(aOffset + 6, ttl, false);
  view.setUint16(aOffset + 10, 4, false); // RDLENGTH = 4
  out.set(answerIp, aOffset + 12);
  return out;
}

/** Builds a deterministic HTTP/1.1 GET request payload. */
export function buildHttpGetPayload(host: string, path: string): Uint8Array {
  return encoder.encode(`GET ${path} HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`);
}

/** Builds a deterministic HTTP/1.1 200 OK response payload. */
export function buildHttpResponsePayload(body: string): Uint8Array {
  const bodyBytes = encoder.encode(body);
  const header = encoder.encode(
    `HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: ${bodyBytes.length}\r\nConnection: close\r\n\r\n`,
  );
  const out = new Uint8Array(header.length + bodyBytes.length);
  out.set(header, 0);
  out.set(bodyBytes, header.length);
  return out;
}

/**
 * Creates an 8-packet deterministic capture sequence:
 * 1-2: DNS A query + response (UDP)
 * 3-5: TCP 3-way handshake
 * 6-7: HTTP GET + 200 OK
 * 8:   TCP FIN-ACK
 */
export function createDnsHttpPackets(): SamplePacket[] {
  const dnsQuery = buildDnsQueryPayload(0x1a2b, 'example.test');
  const dnsResponse = buildDnsResponsePayload(0x1a2b, 'example.test', HTTP_SERVER_IP);
  const httpReq = buildHttpGetPayload('example.test', '/status');
  const httpRes = buildHttpResponsePayload('ok\n');

  const clientUdpPort = 51234;
  const dnsPort = 53;
  const clientTcpPort = 52000;
  const httpPort = 80;

  const clientSeq0 = 1000;
  const serverSeq0 = 5000;

  return [
    {
      tsSec: BASE_TS_SEC,
      tsUsec: 1_000,
      frame: buildEthernetIpv4Frame({
        srcMac: CLIENT_MAC,
        dstMac: DNS_SERVER_MAC,
        srcIp: CLIENT_IP,
        dstIp: DNS_SERVER_IP,
        protocol: IP_PROTO_UDP,
        identification: 0x0101,
        payload: buildUdpSegment({
          srcPort: clientUdpPort,
          dstPort: dnsPort,
          srcIp: CLIENT_IP,
          dstIp: DNS_SERVER_IP,
          payload: dnsQuery,
        }),
      }),
    },
    {
      tsSec: BASE_TS_SEC,
      tsUsec: 14_500,
      frame: buildEthernetIpv4Frame({
        srcMac: DNS_SERVER_MAC,
        dstMac: CLIENT_MAC,
        srcIp: DNS_SERVER_IP,
        dstIp: CLIENT_IP,
        protocol: IP_PROTO_UDP,
        identification: 0x0102,
        payload: buildUdpSegment({
          srcPort: dnsPort,
          dstPort: clientUdpPort,
          srcIp: DNS_SERVER_IP,
          dstIp: CLIENT_IP,
          payload: dnsResponse,
        }),
      }),
    },
    {
      tsSec: BASE_TS_SEC,
      tsUsec: 20_000,
      frame: buildEthernetIpv4Frame({
        srcMac: CLIENT_MAC,
        dstMac: HTTP_SERVER_MAC,
        srcIp: CLIENT_IP,
        dstIp: HTTP_SERVER_IP,
        protocol: IP_PROTO_TCP,
        identification: 0x0201,
        payload: buildTcpSegment({
          srcPort: clientTcpPort,
          dstPort: httpPort,
          seq: clientSeq0,
          ack: 0,
          flags: TCP_FLAG_SYN,
          srcIp: CLIENT_IP,
          dstIp: HTTP_SERVER_IP,
        }),
      }),
    },
    {
      tsSec: BASE_TS_SEC,
      tsUsec: 32_000,
      frame: buildEthernetIpv4Frame({
        srcMac: HTTP_SERVER_MAC,
        dstMac: CLIENT_MAC,
        srcIp: HTTP_SERVER_IP,
        dstIp: CLIENT_IP,
        protocol: IP_PROTO_TCP,
        identification: 0x0202,
        payload: buildTcpSegment({
          srcPort: httpPort,
          dstPort: clientTcpPort,
          seq: serverSeq0,
          ack: clientSeq0 + 1,
          flags: TCP_FLAG_SYN | TCP_FLAG_ACK,
          srcIp: HTTP_SERVER_IP,
          dstIp: CLIENT_IP,
        }),
      }),
    },
    {
      tsSec: BASE_TS_SEC,
      tsUsec: 32_500,
      frame: buildEthernetIpv4Frame({
        srcMac: CLIENT_MAC,
        dstMac: HTTP_SERVER_MAC,
        srcIp: CLIENT_IP,
        dstIp: HTTP_SERVER_IP,
        protocol: IP_PROTO_TCP,
        identification: 0x0203,
        payload: buildTcpSegment({
          srcPort: clientTcpPort,
          dstPort: httpPort,
          seq: clientSeq0 + 1,
          ack: serverSeq0 + 1,
          flags: TCP_FLAG_ACK,
          srcIp: CLIENT_IP,
          dstIp: HTTP_SERVER_IP,
        }),
      }),
    },
    {
      tsSec: BASE_TS_SEC,
      tsUsec: 33_000,
      frame: buildEthernetIpv4Frame({
        srcMac: CLIENT_MAC,
        dstMac: HTTP_SERVER_MAC,
        srcIp: CLIENT_IP,
        dstIp: HTTP_SERVER_IP,
        protocol: IP_PROTO_TCP,
        identification: 0x0204,
        payload: buildTcpSegment({
          srcPort: clientTcpPort,
          dstPort: httpPort,
          seq: clientSeq0 + 1,
          ack: serverSeq0 + 1,
          flags: TCP_FLAG_PSH | TCP_FLAG_ACK,
          srcIp: CLIENT_IP,
          dstIp: HTTP_SERVER_IP,
          payload: httpReq,
        }),
      }),
    },
    {
      tsSec: BASE_TS_SEC,
      tsUsec: 48_000,
      frame: buildEthernetIpv4Frame({
        srcMac: HTTP_SERVER_MAC,
        dstMac: CLIENT_MAC,
        srcIp: HTTP_SERVER_IP,
        dstIp: CLIENT_IP,
        protocol: IP_PROTO_TCP,
        identification: 0x0205,
        payload: buildTcpSegment({
          srcPort: httpPort,
          dstPort: clientTcpPort,
          seq: serverSeq0 + 1,
          ack: clientSeq0 + 1 + httpReq.length,
          flags: TCP_FLAG_PSH | TCP_FLAG_ACK,
          srcIp: HTTP_SERVER_IP,
          dstIp: CLIENT_IP,
          payload: httpRes,
        }),
      }),
    },
    {
      tsSec: BASE_TS_SEC,
      tsUsec: 49_000,
      frame: buildEthernetIpv4Frame({
        srcMac: CLIENT_MAC,
        dstMac: HTTP_SERVER_MAC,
        srcIp: CLIENT_IP,
        dstIp: HTTP_SERVER_IP,
        protocol: IP_PROTO_TCP,
        identification: 0x0206,
        payload: buildTcpSegment({
          srcPort: clientTcpPort,
          dstPort: httpPort,
          seq: clientSeq0 + 1 + httpReq.length,
          ack: serverSeq0 + 1 + httpRes.length,
          flags: TCP_FLAG_FIN | TCP_FLAG_ACK,
          srcIp: CLIENT_IP,
          dstIp: HTTP_SERVER_IP,
        }),
      }),
    },
  ];
}
