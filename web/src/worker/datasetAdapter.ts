import type { WorkspaceDataset, WorkspacePacketRecord } from '../App.ts';
import type { DissectionNode, PacketRow } from '../components/inspector/index.ts';
import type {
  SessionStreamData,
  SessionTlsMetadata,
  StreamTurn,
} from '../components/stream/index.ts';
import type { FilterableRecord, TlsPostureValue } from '../filter/index.ts';
import type {
  DissectedCapture,
  DissectedPacket,
  DissectedPostureReport,
  DissectedSession,
  DissectedTlsSummary,
  DissectedTlsVersion,
} from './types.ts';

const DNS_RCODE_NAMES: Readonly<Record<number, string>> = {
  0: 'NOERROR',
  1: 'FORMERR',
  2: 'SERVFAIL',
  3: 'NXDOMAIN',
  4: 'NOTIMP',
  5: 'REFUSED',
};

const IP_PROTO_NAMES: Readonly<Record<number, string>> = {
  1: 'ICMP',
  6: 'TCP',
  17: 'UDP',
  58: 'ICMPv6',
};

function clampSpan(
  offset: number,
  length: number,
  totalLen: number,
): { readonly offset: number; readonly length: number } {
  const safeTotal = Math.max(0, Math.trunc(totalLen));
  const safeOffset = Number.isFinite(offset)
    ? Math.max(0, Math.min(safeTotal, Math.trunc(offset)))
    : 0;
  const safeLength = Number.isFinite(length)
    ? Math.max(0, Math.min(safeTotal - safeOffset, Math.trunc(length)))
    : 0;
  return { offset: safeOffset, length: safeLength };
}

function makeNode(
  id: string,
  label: string,
  value: string | undefined,
  layer: string,
  offset: number,
  length: number,
  totalLen: number,
  children?: readonly DissectionNode[],
): DissectionNode {
  const span = clampSpan(offset, length, totalLen);
  return {
    id,
    label,
    ...(value !== undefined ? { value } : {}),
    layer,
    offset: span.offset,
    length: span.length,
    ...(children && children.length > 0 ? { children } : {}),
  };
}

/** Maps a Blood `PostureReport` to the UI/filter {@link TlsPostureValue}. */
export function mapPostureToTlsPostureValue(
  report: DissectedPostureReport | null | undefined,
): TlsPostureValue | undefined {
  if (!report) {
    return undefined;
  }
  switch (report.posture) {
    case 'PQC_PROTECTED':
      return report.is_hybrid_kem ? 'hybrid' : 'pqc';
    case 'PQC_OFFERED_CLASSICAL_SELECTED':
    case 'CLASSICAL_HNDL_EXPOSED':
      return 'classical';
    case 'WEAK_OR_DEPRECATED':
      return 'legacy';
    default:
      return 'unknown';
  }
}

function formatTlsVersion(
  version: DissectedTlsVersion | null | undefined,
): string | undefined {
  if (version === null || version === undefined) {
    return undefined;
  }
  if (typeof version === 'string') {
    switch (version) {
      case 'Tls10':
        return 'TLS 1.0';
      case 'Tls11':
        return 'TLS 1.1';
      case 'Tls12':
        return 'TLS 1.2';
      case 'Tls13':
        return 'TLS 1.3';
      default:
        return version;
    }
  }
  if (typeof version === 'object' && 'Unknown' in version) {
    return `0x${version.Unknown.toString(16).padStart(4, '0')}`;
  }
  return undefined;
}

function formatEndpoint(ip: string, port: number): string {
  return ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`;
}

function resolveNetworkIps(pkt: DissectedPacket): {
  readonly srcIp: string;
  readonly dstIp: string;
} {
  if (pkt.network) {
    if ('Ipv4' in pkt.network) {
      return {
        srcIp: pkt.network.Ipv4.src_ip,
        dstIp: pkt.network.Ipv4.dst_ip,
      };
    }
    if ('Ipv6' in pkt.network) {
      return {
        srcIp: pkt.network.Ipv6.src_ip,
        dstIp: pkt.network.Ipv6.dst_ip,
      };
    }
    if ('Arp' in pkt.network) {
      return {
        srcIp: pkt.network.Arp.sender_ip,
        dstIp: pkt.network.Arp.target_ip,
      };
    }
  }
  return {
    srcIp: pkt.link?.src_mac ?? '0.0.0.0',
    dstIp: pkt.link?.dst_mac ?? '0.0.0.0',
  };
}

function resolvePorts(pkt: DissectedPacket): {
  readonly srcPort?: number;
  readonly dstPort?: number;
} {
  if (pkt.transport) {
    if ('Tcp' in pkt.transport) {
      return {
        srcPort: pkt.transport.Tcp.src_port,
        dstPort: pkt.transport.Tcp.dst_port,
      };
    }
    if ('Udp' in pkt.transport) {
      return {
        srcPort: pkt.transport.Udp.src_port,
        dstPort: pkt.transport.Udp.dst_port,
      };
    }
  }
  return {};
}

function resolveProtocol(
  pkt: DissectedPacket,
  captureFormat: string,
): string {
  if (pkt.app === 'Http2Preface') {
    return 'HTTP';
  }
  if (pkt.app && typeof pkt.app === 'object') {
    if ('Http1' in pkt.app) return 'HTTP';
    if ('Quic' in pkt.app) return 'QUIC';
    if ('Dns' in pkt.app) return 'DNS';
  }
  if (pkt.tls) {
    return pkt.tls.transport === 'Quic' || pkt.tls.posture.is_quic
      ? 'QUIC'
      : 'TLS';
  }
  if (pkt.transport) {
    if ('Tcp' in pkt.transport) return 'TCP';
    if ('Udp' in pkt.transport) return 'UDP';
    if ('Icmp' in pkt.transport) return 'ICMP';
  }
  if (pkt.network) {
    if ('Arp' in pkt.network) return 'ARP';
    if ('Ipv6' in pkt.network) return 'IPv6';
    if ('Ipv4' in pkt.network) return 'IPv4';
  }
  return captureFormat.toUpperCase();
}

function formatTcpFlags(pkt: DissectedPacket): string {
  if (!pkt.transport || !('Tcp' in pkt.transport)) {
    return '';
  }
  const f = pkt.transport.Tcp.flags;
  const names: string[] = [];
  if (f.syn) names.push('SYN');
  if (f.ack) names.push('ACK');
  if (f.fin) names.push('FIN');
  if (f.rst) names.push('RST');
  if (f.psh) names.push('PSH');
  if (f.urg) names.push('URG');
  if (f.ece) names.push('ECE');
  if (f.cwr) names.push('CWR');
  return names.length > 0 ? `[${names.join(', ')}]` : '[]';
}

function resolvePacketInfo(pkt: DissectedPacket): string {
  if (pkt.app === 'Http2Preface') {
    return 'HTTP/2 Connection Preface';
  }
  if (pkt.app && typeof pkt.app === 'object') {
    if ('Dns' in pkt.app) {
      const dns = pkt.app.Dns;
      const qname = dns.questions[0]?.qname ?? '<unknown>';
      const kind = dns.qr ? 'Response' : 'Query';
      const rcode = DNS_RCODE_NAMES[dns.rcode] ?? `RCODE ${dns.rcode}`;
      return dns.qr ? `DNS ${kind} ${qname} (${rcode})` : `DNS ${kind} ${qname}`;
    }
    if ('Http1' in pkt.app) {
      const http = pkt.app.Http1;
      if (http.kind === 'request') {
        return `${http.method ?? 'HTTP'} ${http.target ?? '/'} ${http.version}`;
      }
      return `${http.version} ${http.status_code ?? ''} ${http.reason ?? ''}`.trim();
    }
    if ('Quic' in pkt.app) {
      const q = pkt.app.Quic;
      const sniPart = pkt.tls?.sni ? ` SNI=${pkt.tls.sni}` : '';
      return `QUIC ${q.packet_type} (v0x${q.version.toString(16)})${sniPart}`;
    }
  }
  if (pkt.tls) {
    const ver = formatTlsVersion(pkt.tls.tls_version) ?? 'TLS';
    const parts = [ver];
    if (pkt.tls.sni) parts.push(`SNI=${pkt.tls.sni}`);
    if (pkt.tls.pqc_key_exchange) parts.push(`KEM=${pkt.tls.pqc_key_exchange}`);
    return parts.join(' ');
  }
  if (pkt.transport) {
    if ('Tcp' in pkt.transport) {
      const t = pkt.transport.Tcp;
      const retransmit = pkt.flow?.tcp_retransmission ? ' [TCP Retransmission]' : '';
      return `${t.src_port} -> ${t.dst_port} ${formatTcpFlags(pkt)} Seq=${t.seq} Ack=${t.ack} Len=${t.payload_len}${retransmit}`;
    }
    if ('Udp' in pkt.transport) {
      const u = pkt.transport.Udp;
      return `${u.src_port} -> ${u.dst_port} Len=${u.payload_len}`;
    }
    if ('Icmp' in pkt.transport) {
      const icmp = pkt.transport.Icmp;
      return `ICMP${icmp.version === 'v6' ? 'v6' : ''} type=${icmp.icmp_type} code=${icmp.code}`;
    }
  }
  if (pkt.network && 'Arp' in pkt.network) {
    const a = pkt.network.Arp;
    return a.opcode === 1
      ? `Who has ${a.target_ip}? Tell ${a.sender_ip}`
      : `${a.sender_ip} is at ${a.sender_mac}`;
  }
  return `Frame ${pkt.meta.index + 1} (${pkt.bytes.byteLength} bytes)`;
}

function computeLayerOffsets(pkt: DissectedPacket): {
  readonly linkOffset: number;
  readonly linkLen: number;
  readonly netOffset: number;
  readonly netLen: number;
  readonly trOffset: number;
  readonly trLen: number;
  readonly appOffset: number;
  readonly appLen: number;
} {
  const totalLen = pkt.bytes.byteLength;
  const linkOffset = 0;
  const linkLen = pkt.link
    ? Math.min(totalLen, Math.max(0, pkt.link.header_len))
    : 0;

  const netOffset = linkOffset + linkLen;
  let netLen = 0;
  if (pkt.network) {
    if ('Ipv4' in pkt.network) {
      netLen = Math.min(totalLen - netOffset, Math.max(0, pkt.network.Ipv4.header_len));
    } else if ('Ipv6' in pkt.network) {
      const v6 = pkt.network.Ipv6;
      const implied = totalLen - netOffset - Math.max(0, v6.l4_payload_len);
      netLen = Math.min(
        totalLen - netOffset,
        Math.max(40, Number.isFinite(implied) ? implied : 40),
      );
    } else if ('Arp' in pkt.network) {
      netLen = Math.min(totalLen - netOffset, 28);
    }
  }

  const trOffset = netOffset + netLen;
  let trLen = 0;
  if (pkt.transport) {
    if ('Tcp' in pkt.transport) {
      trLen = Math.min(totalLen - trOffset, Math.max(0, pkt.transport.Tcp.header_len));
    } else if ('Udp' in pkt.transport) {
      trLen = Math.min(totalLen - trOffset, Math.max(0, pkt.transport.Udp.header_len));
    } else if ('Icmp' in pkt.transport) {
      trLen = Math.min(totalLen - trOffset, 8);
    }
  }

  const appOffset = trOffset + trLen;
  const appLen = Math.max(0, totalLen - appOffset);

  return {
    linkOffset,
    linkLen,
    netOffset,
    netLen,
    trOffset,
    trLen,
    appOffset,
    appLen,
  };
}

function buildDissectionNodes(pkt: DissectedPacket): readonly DissectionNode[] {
  const idx = pkt.meta.index;
  const totalLen = pkt.bytes.byteLength;
  const off = computeLayerOffsets(pkt);
  const node = (
    suffix: string,
    label: string,
    value: string | undefined,
    layer: string,
    offset: number,
    length: number,
    children?: readonly DissectionNode[],
  ): DissectionNode => makeNode(`pkt-${idx}-${suffix}`, label, value, layer, offset, length, totalLen, children);

  const nodes: DissectionNode[] = [
    node('frame', `Frame ${idx + 1}`, `${pkt.meta.capLen} bytes on wire (${pkt.meta.origLen} orig)`, 'frame', 0, totalLen),
  ];

  if (pkt.link) {
    const l = pkt.link;
    const linkChildren: DissectionNode[] = [
      ...(l.dst_mac ? [node('link-dst', 'Destination MAC', l.dst_mac, 'link', off.linkOffset, 6)] : []),
      ...(l.src_mac ? [node('link-src', 'Source MAC', l.src_mac, 'link', off.linkOffset + 6, 6)] : []),
      node('link-ethertype', 'EtherType', `0x${l.ethertype.toString(16).padStart(4, '0')}`, 'link', off.linkOffset + Math.max(0, off.linkLen - 2), 2),
    ];
    nodes.push(node('link', `Link (${l.kind})`, `${l.src_mac ?? 'n/a'} -> ${l.dst_mac ?? 'n/a'}`, 'link', off.linkOffset, off.linkLen, linkChildren));
  }

  if (pkt.network) {
    const no = off.netOffset;
    const nl = off.netLen;
    if ('Ipv4' in pkt.network) {
      const v4 = pkt.network.Ipv4;
      nodes.push(node('net', 'Internet Protocol Version 4', `${v4.src_ip} -> ${v4.dst_ip}`, 'network', no, nl, [
        node('net-ttl', 'Time to Live', String(v4.ttl), 'network', no + 8, 1),
        node('net-proto', 'Protocol', String(v4.protocol), 'network', no + 9, 1),
        node('net-src', 'Source Address', v4.src_ip, 'network', no + 12, 4),
        node('net-dst', 'Destination Address', v4.dst_ip, 'network', no + 16, 4),
      ]));
    } else if ('Ipv6' in pkt.network) {
      const v6 = pkt.network.Ipv6;
      nodes.push(node('net', 'Internet Protocol Version 6', `${v6.src_ip} -> ${v6.dst_ip}`, 'network', no, nl, [
        node('net-hop', 'Hop Limit', String(v6.hop_limit), 'network', no + 7, 1),
        node('net-src', 'Source Address', v6.src_ip, 'network', no + 8, 16),
        node('net-dst', 'Destination Address', v6.dst_ip, 'network', no + 24, 16),
      ]));
    } else if ('Arp' in pkt.network) {
      const arp = pkt.network.Arp;
      nodes.push(node('net', 'Address Resolution Protocol', `${arp.sender_ip} -> ${arp.target_ip}`, 'network', no, nl));
    }
  }

  if (pkt.transport) {
    const to = off.trOffset;
    const tl = off.trLen;
    if ('Tcp' in pkt.transport) {
      const tcp = pkt.transport.Tcp;
      nodes.push(node('tr', 'Transmission Control Protocol', `${tcp.src_port} -> ${tcp.dst_port} ${formatTcpFlags(pkt)}`, 'transport', to, tl, [
        node('tr-sport', 'Source Port', String(tcp.src_port), 'transport', to, 2),
        node('tr-dport', 'Destination Port', String(tcp.dst_port), 'transport', to + 2, 2),
        node('tr-seq', 'Sequence Number', String(tcp.seq), 'transport', to + 4, 4),
        node('tr-ack', 'Acknowledgment Number', String(tcp.ack), 'transport', to + 8, 4),
        node('tr-flags', 'Flags', formatTcpFlags(pkt), 'transport', to + 13, 1),
      ]));
    } else if ('Udp' in pkt.transport) {
      const udp = pkt.transport.Udp;
      nodes.push(node('tr', 'User Datagram Protocol', `${udp.src_port} -> ${udp.dst_port}`, 'transport', to, tl, [
        node('tr-sport', 'Source Port', String(udp.src_port), 'transport', to, 2),
        node('tr-dport', 'Destination Port', String(udp.dst_port), 'transport', to + 2, 2),
        node('tr-len', 'Length', String(udp.length), 'transport', to + 4, 2),
      ]));
    } else if ('Icmp' in pkt.transport) {
      const icmp = pkt.transport.Icmp;
      nodes.push(node('tr', `ICMP${icmp.version === 'v6' ? 'v6' : ''}`, `type=${icmp.icmp_type} code=${icmp.code}`, 'transport', to, tl));
    }
  }

  const ao = off.appOffset;
  const al = off.appLen;
  if (pkt.app === 'Http2Preface') {
    nodes.push(node('app', 'HTTP/2 Preface', 'PRI * HTTP/2.0', 'application', ao, al));
  } else if (pkt.app && typeof pkt.app === 'object') {
    if ('Dns' in pkt.app) {
      const dns = pkt.app.Dns;
      const dnsChildren = dns.questions.map((q, qi) =>
        node(`dns-q-${qi}`, 'Question', `${q.qname} (type ${q.qtype})`, 'application', ao, al),
      );
      nodes.push(node('app', 'Domain Name System', `id=0x${dns.id.toString(16)} rcode=${DNS_RCODE_NAMES[dns.rcode] ?? dns.rcode}`, 'application', ao, al, dnsChildren));
    } else if ('Http1' in pkt.app) {
      const http = pkt.app.Http1;
      const summary = http.kind === 'request'
        ? `${http.method ?? 'HTTP'} ${http.target ?? '/'}`
        : `${http.version} ${http.status_code ?? ''}`.trim();
      nodes.push(node('app', 'Hypertext Transfer Protocol', summary, 'application', ao, al));
    } else if ('Quic' in pkt.app) {
      const q = pkt.app.Quic;
      nodes.push(node('app', 'QUIC', `${q.packet_type} v0x${q.version.toString(16)} dcid=${q.dcid}`, 'application', ao, al));
    }
  }

  if (pkt.tls) {
    const ver = formatTlsVersion(pkt.tls.tls_version);
    const tlsChildren: DissectionNode[] = [
      ...(ver ? [node('tls-ver', 'Version', ver, 'tls', ao, al)] : []),
      ...(pkt.tls.sni ? [node('tls-sni', 'Server Name', pkt.tls.sni, 'tls', ao, al)] : []),
      ...(pkt.tls.pqc_key_exchange ? [node('tls-kem', 'PQC Key Exchange', pkt.tls.pqc_key_exchange, 'tls', ao, al)] : []),
      ...(pkt.tls.ja4 ? [node('tls-ja4', 'JA4 Fingerprint', pkt.tls.ja4.fingerprint, 'tls', ao, al)] : []),
    ];
    nodes.push(node('tls', 'Transport Layer Security', `${ver ?? 'TLS'} (${pkt.tls.posture.posture})`, 'tls', ao, al, tlsChildren));
  }

  return nodes;
}

function buildSessionTlsMetadata(
  tls: DissectedTlsSummary | null,
): SessionTlsMetadata | undefined {
  if (!tls) {
    return undefined;
  }
  const posture = mapPostureToTlsPostureValue(tls.posture);
  const cipher = tls.posture.selected_cipher_suite;
  return {
    version: formatTlsVersion(tls.tls_version),
    posture,
    pqcKeyExchange: tls.pqc_key_exchange ?? undefined,
    cipherSuite:
      cipher !== null ? `0x${cipher.toString(16).padStart(4, '0')}` : undefined,
    sni: tls.sni ?? undefined,
    alpn: tls.alpn ?? undefined,
    ja4: tls.ja4?.fingerprint ?? undefined,
  };
}

function resolveSessionProtocol(
  sess: DissectedSession,
  packets: readonly DissectedPacket[],
): string {
  if (sess.tls) {
    return sess.tls.transport === 'Quic' || sess.tls.posture.is_quic
      ? 'QUIC'
      : 'TLS';
  }
  for (const pkt of packets) {
    if (pkt.app === 'Http2Preface') return 'HTTP';
    if (pkt.app && typeof pkt.app === 'object') {
      if ('Http1' in pkt.app) return 'HTTP';
      if ('Quic' in pkt.app) return 'QUIC';
      if ('Dns' in pkt.app) return 'DNS';
    }
  }
  return IP_PROTO_NAMES[sess.proto] ?? `PROTO-${sess.proto}`;
}

/**
 * Converts a {@link DissectedCapture} from `dissect_capture` into a
 * {@link WorkspaceDataset} ready for `PacketTable`, `FilterBar`,
 * `DissectionTree`, `HexViewer`, `PqcPostureBar`, and `SessionStreamFollower`.
 */
//bsq:future-use gofastercloud/wasmshark#67
export function buildDatasetFromDissectedCapture(
  capture: DissectedCapture,
): WorkspaceDataset {
  const sessionById = new Map<number, DissectedSession>();
  for (const sess of capture.sessions) {
    sessionById.set(sess.flow_id, sess);
  }

  const packetsByFlow = new Map<number, DissectedPacket[]>();
  const packets: WorkspacePacketRecord[] = capture.packets.map((pkt) => {
    const flowId = pkt.flow?.flow_id;
    if (flowId !== undefined) {
      let list = packetsByFlow.get(flowId);
      if (!list) {
        list = [];
        packetsByFlow.set(flowId, list);
      }
      list.push(pkt);
    }

    const session = flowId !== undefined ? sessionById.get(flowId) : undefined;
    const effectiveTls = pkt.tls ?? session?.tls ?? null;
    const tlsPosture = mapPostureToTlsPostureValue(effectiveTls?.posture);
    const { srcIp, dstIp } = resolveNetworkIps(pkt);
    const { srcPort, dstPort } = resolvePorts(pkt);
    const protocol = resolveProtocol(pkt, capture.index.format);
    const timestampSec = pkt.meta.tsSec + pkt.meta.tsNsec / 1_000_000_000;
    const sessionId =
      flowId !== undefined ? String(flowId) : `frame-${pkt.meta.index + 1}`;

    const row: PacketRow = {
      index: pkt.meta.index,
      frameNumber: pkt.meta.index + 1,
      timestampSec,
      srcIp,
      dstIp,
      ...(srcPort !== undefined ? { srcPort } : {}),
      ...(dstPort !== undefined ? { dstPort } : {}),
      protocol,
      length: pkt.bytes.byteLength || pkt.meta.capLen,
      info: resolvePacketInfo(pkt),
      ...(tlsPosture !== undefined ? { tlsPosture } : {}),
    };

    const dns =
      pkt.app && typeof pkt.app === 'object' && 'Dns' in pkt.app
        ? pkt.app.Dns
        : null;
    const tlsVersion = formatTlsVersion(effectiveTls?.tls_version);
    const tlsPqc =
      tlsPosture === 'pqc' || tlsPosture === 'hybrid'
        ? true
        : effectiveTls
          ? false
          : undefined;

    const filterRecord: FilterableRecord = {
      session: sessionId,
      ipSrc: srcIp,
      ipDst: dstIp,
      proto: protocol.toLowerCase(),
      ...(srcPort !== undefined ? { srcPort } : {}),
      ...(dstPort !== undefined ? { dstPort } : {}),
      ...(pkt.flow ? { tcpFlagsRst: pkt.flow.tcp_rst } : {}),
      ...(pkt.flow ? { tcpRetransmit: pkt.flow.tcp_retransmission } : {}),
      ...(tlsVersion !== undefined ? { tlsVersion } : {}),
      ...(tlsPqc !== undefined ? { tlsPqc } : {}),
      ...(tlsPosture !== undefined ? { tlsPosture } : {}),
      ...(effectiveTls?.sni ? { tlsSni: effectiveTls.sni } : {}),
      ...(effectiveTls?.ja4 ? { tlsJa4: effectiveTls.ja4.fingerprint } : {}),
      ...(dns?.questions[0]?.qname ? { dnsQname: dns.questions[0].qname } : {}),
      ...(dns
        ? { dnsRcode: DNS_RCODE_NAMES[dns.rcode] ?? String(dns.rcode) }
        : {}),
    };

    return {
      row,
      filterRecord,
      sessionId,
      dissection: buildDissectionNodes(pkt),
      bytes: pkt.bytes,
    };
  });

  const streams: SessionStreamData[] = capture.sessions.map((sess) => {
    const flowPackets = packetsByFlow.get(sess.flow_id) ?? [];
    const turns: StreamTurn[] = [];
    for (const pkt of flowPackets) {
      const { appOffset, appLen } = computeLayerOffsets(pkt);
      if (appLen <= 0) {
        continue;
      }
      const payload = pkt.bytes.slice(appOffset, appOffset + appLen);
      turns.push({
        direction:
          pkt.flow?.direction === 'responder_to_initiator' ? 's2c' : 'c2s',
        timestampSec: pkt.meta.tsSec + pkt.meta.tsNsec / 1_000_000_000,
        payload,
      });
    }

    const tlsMeta = buildSessionTlsMetadata(sess.tls);
    return {
      sessionId: String(sess.flow_id),
      clientEndpoint: formatEndpoint(sess.initiator_ip, sess.initiator_port),
      serverEndpoint: formatEndpoint(sess.responder_ip, sess.responder_port),
      protocol: resolveSessionProtocol(sess, flowPackets),
      ...(tlsMeta ? { tls: tlsMeta } : {}),
      turns,
    };
  });

  return { packets, streams };
}
