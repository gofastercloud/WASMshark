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
    if ('Ipv4' in pkt.network && pkt.network.Ipv4) {
      return {
        srcIp: pkt.network.Ipv4.src_ip ?? '0.0.0.0',
        dstIp: pkt.network.Ipv4.dst_ip ?? '0.0.0.0',
      };
    }
    if ('Ipv6' in pkt.network && pkt.network.Ipv6) {
      return {
        srcIp: pkt.network.Ipv6.src_ip ?? '::',
        dstIp: pkt.network.Ipv6.dst_ip ?? '::',
      };
    }
    if ('Arp' in pkt.network && pkt.network.Arp) {
      return {
        srcIp: pkt.network.Arp.sender_ip ?? '0.0.0.0',
        dstIp: pkt.network.Arp.target_ip ?? '0.0.0.0',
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
    if ('Tcp' in pkt.transport && pkt.transport.Tcp) {
      return {
        ...(typeof pkt.transport.Tcp.src_port === 'number'
          ? { srcPort: pkt.transport.Tcp.src_port }
          : {}),
        ...(typeof pkt.transport.Tcp.dst_port === 'number'
          ? { dstPort: pkt.transport.Tcp.dst_port }
          : {}),
      };
    }
    if ('Udp' in pkt.transport && pkt.transport.Udp) {
      return {
        ...(typeof pkt.transport.Udp.src_port === 'number'
          ? { srcPort: pkt.transport.Udp.src_port }
          : {}),
        ...(typeof pkt.transport.Udp.dst_port === 'number'
          ? { dstPort: pkt.transport.Udp.dst_port }
          : {}),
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
    if ('Http1' in pkt.app && pkt.app.Http1) return 'HTTP';
    if ('Quic' in pkt.app && pkt.app.Quic) return 'QUIC';
    if ('Dns' in pkt.app && pkt.app.Dns) return 'DNS';
  }
  if (pkt.tls) {
    return pkt.tls.transport === 'Quic' || Boolean(pkt.tls.posture?.is_quic)
      ? 'QUIC'
      : 'TLS';
  }
  if (pkt.transport) {
    if ('Tcp' in pkt.transport && pkt.transport.Tcp) return 'TCP';
    if ('Udp' in pkt.transport && pkt.transport.Udp) return 'UDP';
    if ('Icmp' in pkt.transport && pkt.transport.Icmp) return 'ICMP';
  }
  if (pkt.network) {
    if ('Arp' in pkt.network && pkt.network.Arp) return 'ARP';
    if ('Ipv6' in pkt.network && pkt.network.Ipv6) return 'IPv6';
    if ('Ipv4' in pkt.network && pkt.network.Ipv4) return 'IPv4';
  }
  return (captureFormat || 'unknown').toUpperCase();
}

function formatTcpFlags(pkt: DissectedPacket): string {
  if (!pkt.transport || !('Tcp' in pkt.transport) || !pkt.transport.Tcp) {
    return '';
  }
  const f = pkt.transport.Tcp.flags;
  if (!f) {
    return '';
  }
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
  const byteLen = pkt.bytes?.byteLength ?? 0;
  if (pkt.app === 'Http2Preface') {
    return 'HTTP/2 Connection Preface';
  }
  if (pkt.app && typeof pkt.app === 'object') {
    if ('Dns' in pkt.app && pkt.app.Dns) {
      const dns = pkt.app.Dns;
      const questions = Array.isArray(dns.questions) ? dns.questions : [];
      const qname = questions[0]?.qname ?? '<unknown>';
      const kind = dns.qr ? 'Response' : 'Query';
      const rcode = DNS_RCODE_NAMES[dns.rcode] ?? `RCODE ${dns.rcode ?? 0}`;
      return dns.qr ? `DNS ${kind} ${qname} (${rcode})` : `DNS ${kind} ${qname}`;
    }
    if ('Http1' in pkt.app && pkt.app.Http1) {
      const http = pkt.app.Http1;
      const ver = http.version ?? 'HTTP/1.1';
      if (http.kind === 'request') {
        return `${http.method ?? 'HTTP'} ${http.target ?? '/'} ${ver}`;
      }
      return `${ver} ${http.status_code ?? ''} ${http.reason ?? ''}`.trim();
    }
    if ('Quic' in pkt.app && pkt.app.Quic) {
      const q = pkt.app.Quic;
      const verHex = typeof q.version === 'number' ? q.version.toString(16) : '0';
      const sniPart = pkt.tls?.sni ? ` SNI=${pkt.tls.sni}` : '';
      return `QUIC ${q.packet_type ?? 'Packet'} (v0x${verHex})${sniPart}`;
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
    if ('Tcp' in pkt.transport && pkt.transport.Tcp) {
      const t = pkt.transport.Tcp;
      const retransmit = pkt.flow?.tcp_retransmission ? ' [TCP Retransmission]' : '';
      const flagsStr = formatTcpFlags(pkt);
      const flagPart = flagsStr ? ` ${flagsStr}` : '';
      return `${t.src_port ?? 0} -> ${t.dst_port ?? 0}${flagPart} Seq=${t.seq ?? 0} Ack=${t.ack ?? 0} Len=${t.payload_len ?? 0}${retransmit}`;
    }
    if ('Udp' in pkt.transport && pkt.transport.Udp) {
      const u = pkt.transport.Udp;
      return `${u.src_port ?? 0} -> ${u.dst_port ?? 0} Len=${u.payload_len ?? 0}`;
    }
    if ('Icmp' in pkt.transport && pkt.transport.Icmp) {
      const icmp = pkt.transport.Icmp;
      return `ICMP${icmp.version === 'v6' ? 'v6' : ''} type=${icmp.icmp_type ?? 0} code=${icmp.code ?? 0}`;
    }
  }
  if (pkt.network && 'Arp' in pkt.network && pkt.network.Arp) {
    const a = pkt.network.Arp;
    return a.opcode === 1
      ? `Who has ${a.target_ip ?? '0.0.0.0'}? Tell ${a.sender_ip ?? '0.0.0.0'}`
      : `${a.sender_ip ?? '0.0.0.0'} is at ${a.sender_mac ?? '00:00:00:00:00:00'}`;
  }
  return `Frame ${pkt.meta.index + 1} (${byteLen} bytes)`;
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
  const totalLen = pkt.bytes?.byteLength ?? 0;
  const linkOffset = 0;
  const linkHeaderLen =
    typeof pkt.link?.header_len === 'number' && Number.isFinite(pkt.link.header_len)
      ? pkt.link.header_len
      : 0;
  const linkLen = pkt.link ? Math.min(totalLen, Math.max(0, linkHeaderLen)) : 0;

  const netOffset = linkOffset + linkLen;
  let netLen = 0;
  if (pkt.network) {
    if ('Ipv4' in pkt.network && pkt.network.Ipv4) {
      const v4Len =
        typeof pkt.network.Ipv4.header_len === 'number' &&
        Number.isFinite(pkt.network.Ipv4.header_len)
          ? pkt.network.Ipv4.header_len
          : 0;
      netLen = Math.min(totalLen - netOffset, Math.max(0, v4Len));
    } else if ('Ipv6' in pkt.network && pkt.network.Ipv6) {
      const v6 = pkt.network.Ipv6;
      const l4Len =
        typeof v6.l4_payload_len === 'number' && Number.isFinite(v6.l4_payload_len)
          ? Math.max(0, v6.l4_payload_len)
          : 0;
      const implied = totalLen - netOffset - l4Len;
      netLen = Math.min(
        totalLen - netOffset,
        Math.max(40, Number.isFinite(implied) ? implied : 40),
      );
    } else if ('Arp' in pkt.network && pkt.network.Arp) {
      netLen = Math.min(totalLen - netOffset, 28);
    }
  }

  const trOffset = netOffset + netLen;
  let trLen = 0;
  if (pkt.transport) {
    if ('Tcp' in pkt.transport && pkt.transport.Tcp) {
      const tcpLen =
        typeof pkt.transport.Tcp.header_len === 'number' &&
        Number.isFinite(pkt.transport.Tcp.header_len)
          ? pkt.transport.Tcp.header_len
          : 0;
      trLen = Math.min(totalLen - trOffset, Math.max(0, tcpLen));
    } else if ('Udp' in pkt.transport && pkt.transport.Udp) {
      const udpLen =
        typeof pkt.transport.Udp.header_len === 'number' &&
        Number.isFinite(pkt.transport.Udp.header_len)
          ? pkt.transport.Udp.header_len
          : 0;
      trLen = Math.min(totalLen - trOffset, Math.max(0, udpLen));
    } else if ('Icmp' in pkt.transport && pkt.transport.Icmp) {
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
  const totalLen = pkt.bytes?.byteLength ?? 0;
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
    const ethertypeHex =
      typeof l.ethertype === 'number'
        ? `0x${l.ethertype.toString(16).padStart(4, '0')}`
        : '0x0000';
    const linkChildren: DissectionNode[] = [
      ...(l.dst_mac ? [node('link-dst', 'Destination MAC', l.dst_mac, 'link', off.linkOffset, 6)] : []),
      ...(l.src_mac ? [node('link-src', 'Source MAC', l.src_mac, 'link', off.linkOffset + 6, 6)] : []),
      node('link-ethertype', 'EtherType', ethertypeHex, 'link', off.linkOffset + Math.max(0, off.linkLen - 2), 2),
    ];
    nodes.push(node('link', `Link (${l.kind ?? 'unknown'})`, `${l.src_mac ?? 'n/a'} -> ${l.dst_mac ?? 'n/a'}`, 'link', off.linkOffset, off.linkLen, linkChildren));
  }

  if (pkt.network) {
    const no = off.netOffset;
    const nl = off.netLen;
    if ('Ipv4' in pkt.network && pkt.network.Ipv4) {
      const v4 = pkt.network.Ipv4;
      const srcIp = v4.src_ip ?? '0.0.0.0';
      const dstIp = v4.dst_ip ?? '0.0.0.0';
      nodes.push(node('net', 'Internet Protocol Version 4', `${srcIp} -> ${dstIp}`, 'network', no, nl, [
        node('net-ttl', 'Time to Live', String(v4.ttl ?? 0), 'network', no + 8, 1),
        node('net-proto', 'Protocol', String(v4.protocol ?? 0), 'network', no + 9, 1),
        node('net-src', 'Source Address', srcIp, 'network', no + 12, 4),
        node('net-dst', 'Destination Address', dstIp, 'network', no + 16, 4),
      ]));
    } else if ('Ipv6' in pkt.network && pkt.network.Ipv6) {
      const v6 = pkt.network.Ipv6;
      const srcIp = v6.src_ip ?? '::';
      const dstIp = v6.dst_ip ?? '::';
      nodes.push(node('net', 'Internet Protocol Version 6', `${srcIp} -> ${dstIp}`, 'network', no, nl, [
        node('net-hop', 'Hop Limit', String(v6.hop_limit ?? 0), 'network', no + 7, 1),
        node('net-src', 'Source Address', srcIp, 'network', no + 8, 16),
        node('net-dst', 'Destination Address', dstIp, 'network', no + 24, 16),
      ]));
    } else if ('Arp' in pkt.network && pkt.network.Arp) {
      const arp = pkt.network.Arp;
      nodes.push(node('net', 'Address Resolution Protocol', `${arp.sender_ip ?? '0.0.0.0'} -> ${arp.target_ip ?? '0.0.0.0'}`, 'network', no, nl));
    }
  }

  if (pkt.transport) {
    const to = off.trOffset;
    const tl = off.trLen;
    if ('Tcp' in pkt.transport && pkt.transport.Tcp) {
      const tcp = pkt.transport.Tcp;
      const flagsStr = formatTcpFlags(pkt);
      nodes.push(node('tr', 'Transmission Control Protocol', `${tcp.src_port ?? 0} -> ${tcp.dst_port ?? 0}${flagsStr ? ` ${flagsStr}` : ''}`, 'transport', to, tl, [
        node('tr-sport', 'Source Port', String(tcp.src_port ?? 0), 'transport', to, 2),
        node('tr-dport', 'Destination Port', String(tcp.dst_port ?? 0), 'transport', to + 2, 2),
        node('tr-seq', 'Sequence Number', String(tcp.seq ?? 0), 'transport', to + 4, 4),
        node('tr-ack', 'Acknowledgment Number', String(tcp.ack ?? 0), 'transport', to + 8, 4),
        node('tr-flags', 'Flags', flagsStr || '[]', 'transport', to + 13, 1),
      ]));
    } else if ('Udp' in pkt.transport && pkt.transport.Udp) {
      const udp = pkt.transport.Udp;
      nodes.push(node('tr', 'User Datagram Protocol', `${udp.src_port ?? 0} -> ${udp.dst_port ?? 0}`, 'transport', to, tl, [
        node('tr-sport', 'Source Port', String(udp.src_port ?? 0), 'transport', to, 2),
        node('tr-dport', 'Destination Port', String(udp.dst_port ?? 0), 'transport', to + 2, 2),
        node('tr-len', 'Length', String(udp.length ?? 0), 'transport', to + 4, 2),
      ]));
    } else if ('Icmp' in pkt.transport && pkt.transport.Icmp) {
      const icmp = pkt.transport.Icmp;
      nodes.push(node('tr', `ICMP${icmp.version === 'v6' ? 'v6' : ''}`, `type=${icmp.icmp_type ?? 0} code=${icmp.code ?? 0}`, 'transport', to, tl));
    }
  }

  const ao = off.appOffset;
  const al = off.appLen;
  if (pkt.app === 'Http2Preface') {
    nodes.push(node('app', 'HTTP/2 Preface', 'PRI * HTTP/2.0', 'application', ao, al));
  } else if (pkt.app && typeof pkt.app === 'object') {
    if ('Dns' in pkt.app && pkt.app.Dns) {
      const dns = pkt.app.Dns;
      const questions = Array.isArray(dns.questions) ? dns.questions : [];
      const dnsChildren = questions.map((q, qi) =>
        node(`dns-q-${qi}`, 'Question', `${q?.qname ?? '<unknown>'} (type ${q?.qtype ?? 0})`, 'application', ao, al),
      );
      const idHex = typeof dns.id === 'number' ? dns.id.toString(16) : '0';
      nodes.push(node('app', 'Domain Name System', `id=0x${idHex} rcode=${DNS_RCODE_NAMES[dns.rcode] ?? dns.rcode ?? 0}`, 'application', ao, al, dnsChildren));
    } else if ('Http1' in pkt.app && pkt.app.Http1) {
      const http = pkt.app.Http1;
      const ver = http.version ?? 'HTTP/1.1';
      const summary = http.kind === 'request'
        ? `${http.method ?? 'HTTP'} ${http.target ?? '/'}`
        : `${ver} ${http.status_code ?? ''}`.trim();
      nodes.push(node('app', 'Hypertext Transfer Protocol', summary, 'application', ao, al));
    } else if ('Quic' in pkt.app && pkt.app.Quic) {
      const q = pkt.app.Quic;
      const verHex = typeof q.version === 'number' ? q.version.toString(16) : '0';
      nodes.push(node('app', 'QUIC', `${q.packet_type ?? 'Packet'} v0x${verHex} dcid=${q.dcid ?? ''}`, 'application', ao, al));
    }
  }

  if (pkt.tls) {
    const ver = formatTlsVersion(pkt.tls.tls_version);
    const postureLabel = pkt.tls.posture?.posture ?? 'UNKNOWN';
    const tlsChildren: DissectionNode[] = [
      ...(ver ? [node('tls-ver', 'Version', ver, 'tls', ao, al)] : []),
      ...(pkt.tls.sni ? [node('tls-sni', 'Server Name', pkt.tls.sni, 'tls', ao, al)] : []),
      ...(pkt.tls.pqc_key_exchange ? [node('tls-kem', 'PQC Key Exchange', pkt.tls.pqc_key_exchange, 'tls', ao, al)] : []),
      ...(pkt.tls.ja4?.fingerprint ? [node('tls-ja4', 'JA4 Fingerprint', pkt.tls.ja4.fingerprint, 'tls', ao, al)] : []),
    ];
    nodes.push(node('tls', 'Transport Layer Security', `${ver ?? 'TLS'} (${postureLabel})`, 'tls', ao, al, tlsChildren));
  }

  return nodes;
}

function buildSessionTlsMetadata(
  tls: DissectedTlsSummary | null | undefined,
): SessionTlsMetadata | undefined {
  if (!tls) {
    return undefined;
  }
  const posture = mapPostureToTlsPostureValue(tls.posture);
  const cipher = tls.posture?.selected_cipher_suite;
  return {
    version: formatTlsVersion(tls.tls_version),
    posture,
    pqcKeyExchange: tls.pqc_key_exchange ?? undefined,
    cipherSuite:
      typeof cipher === 'number'
        ? `0x${cipher.toString(16).padStart(4, '0')}`
        : undefined,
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
    return sess.tls.transport === 'Quic' || Boolean(sess.tls.posture?.is_quic)
      ? 'QUIC'
      : 'TLS';
  }
  for (const pkt of packets) {
    if (pkt.app === 'Http2Preface') return 'HTTP';
    if (pkt.app && typeof pkt.app === 'object') {
      if ('Http1' in pkt.app && pkt.app.Http1) return 'HTTP';
      if ('Quic' in pkt.app && pkt.app.Quic) return 'QUIC';
      if ('Dns' in pkt.app && pkt.app.Dns) return 'DNS';
    }
  }
  return IP_PROTO_NAMES[sess.proto] ?? `PROTO-${sess.proto}`;
}

/**
 * Converts a {@link DissectedCapture} from `dissect_capture` into a
 * {@link WorkspaceDataset} ready for `PacketTable`, `FilterBar`,
 * `DissectionTree`, `HexViewer`, `PqcPostureBar`, and `SessionStreamFollower`.
 */
export function buildDatasetFromDissectedCapture(
  capture: DissectedCapture,
): WorkspaceDataset {
  const sessionList = Array.isArray(capture.sessions) ? capture.sessions : [];
  const packetList = Array.isArray(capture.packets) ? capture.packets : [];
  const captureFormat = capture.index?.format ?? 'unknown';

  const sessionById = new Map<number, DissectedSession>();
  for (const sess of sessionList) {
    sessionById.set(sess.flow_id, sess);
  }

  const packetsByFlow = new Map<number, DissectedPacket[]>();
  const packets: WorkspacePacketRecord[] = packetList.map((pkt) => {
    const pktBytes = pkt.bytes ?? new Uint8Array(0);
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
    const protocol = resolveProtocol(pkt, captureFormat);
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
      length: pktBytes.byteLength || pkt.meta.capLen,
      info: resolvePacketInfo(pkt),
      ...(tlsPosture !== undefined ? { tlsPosture } : {}),
    };

    const dns =
      pkt.app && typeof pkt.app === 'object' && 'Dns' in pkt.app && pkt.app.Dns
        ? pkt.app.Dns
        : null;
    const dnsQuestions = dns && Array.isArray(dns.questions) ? dns.questions : [];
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
      ...(pkt.flow ? { tcpFlagsRst: Boolean(pkt.flow.tcp_rst) } : {}),
      ...(pkt.flow ? { tcpRetransmit: Boolean(pkt.flow.tcp_retransmission) } : {}),
      ...(tlsVersion !== undefined ? { tlsVersion } : {}),
      ...(tlsPqc !== undefined ? { tlsPqc } : {}),
      ...(tlsPosture !== undefined ? { tlsPosture } : {}),
      ...(effectiveTls?.sni ? { tlsSni: effectiveTls.sni } : {}),
      ...(effectiveTls?.ja4?.fingerprint ? { tlsJa4: effectiveTls.ja4.fingerprint } : {}),
      ...(dnsQuestions[0]?.qname ? { dnsQname: dnsQuestions[0].qname } : {}),
      ...(dns
        ? { dnsRcode: DNS_RCODE_NAMES[dns.rcode] ?? String(dns.rcode ?? 0) }
        : {}),
    };

    let cachedDissection: readonly DissectionNode[] | undefined;
    return {
      row,
      filterRecord,
      sessionId,
      get dissection(): readonly DissectionNode[] {
        if (cachedDissection === undefined) {
          cachedDissection = buildDissectionNodes(pkt);
        }
        return cachedDissection;
      },
      bytes: pktBytes,
    };
  });

  const streams: SessionStreamData[] = sessionList.map((sess) => {
    const flowPackets = packetsByFlow.get(sess.flow_id) ?? [];
    const turns: StreamTurn[] = [];
    for (const pkt of flowPackets) {
      const pktBytes = pkt.bytes ?? new Uint8Array(0);
      const { appOffset, appLen } = computeLayerOffsets(pkt);
      if (appLen <= 0) {
        continue;
      }
      const payload = pktBytes.subarray(appOffset, appOffset + appLen);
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
      clientEndpoint: formatEndpoint(sess.initiator_ip ?? '0.0.0.0', sess.initiator_port ?? 0),
      serverEndpoint: formatEndpoint(sess.responder_ip ?? '0.0.0.0', sess.responder_port ?? 0),
      protocol: resolveSessionProtocol(sess, flowPackets),
      ...(tlsMeta ? { tls: tlsMeta } : {}),
      turns,
    };
  });

  return { packets, streams };
}
