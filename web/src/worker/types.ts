export type CaptureFormat = 'unknown' | 'pcap' | 'pcapng';

export const ABI_STATUS = {
  OK: 0,
  NULL_OR_EMPTY: 1,
  TOO_SHORT: 2,
  INVALID_MAGIC: 3,
  UNSUPPORTED_VERSION: 4,
  INVALID_TIMESTAMP: 5,
  CORRUPT_HEADER: 6,
  ALLOC_FAILED: 7,
  OUT_OF_BOUNDS: 8,
} as const;

export type WasmErrorCode =
  | 'MODULE_UNAVAILABLE'
  | 'INCOMPATIBLE_ABI'
  | 'NULL_OR_EMPTY'
  | 'TOO_SHORT'
  | 'INVALID_MAGIC'
  | 'UNSUPPORTED_VERSION'
  | 'INVALID_TIMESTAMP'
  | 'CORRUPT_HEADER'
  | 'ALLOC_FAILED'
  | 'OUT_OF_BOUNDS'
  | 'INVALID_RESULT_BUFFER'
  | 'WORKER_ERROR'
  | 'WORKER_TERMINATED';

export interface SerializedError {
  readonly code: WasmErrorCode;
  readonly message: string;
  readonly status?: number;
}

export interface PacketMeta {
  readonly index: number;
  readonly tsSec: number;
  readonly tsNsec: number;
  readonly capLen: number;
  readonly origLen: number;
  readonly dataOffset: number;
  readonly linkType: number;
  readonly interfaceId: number;
}

export interface CaptureIndex {
  readonly format: CaptureFormat;
  readonly packetCount: number;
  readonly truncated: boolean;
  readonly packets: readonly PacketMeta[];
}

export interface DissectedVlanTag {
  readonly tpid: number;
  readonly pcp: number;
  readonly dei: number;
  readonly vid: number;
}

export interface DissectedLink {
  readonly kind: string;
  readonly src_mac: string | null;
  readonly dst_mac: string | null;
  readonly vlan_count: number;
  readonly outer_vlan: DissectedVlanTag | null;
  readonly inner_vlan: DissectedVlanTag | null;
  readonly ethertype: number;
  readonly header_len: number;
}

export interface DissectedArp {
  readonly htype: number;
  readonly ptype: number;
  readonly hlen: number;
  readonly plen: number;
  readonly opcode: number;
  readonly sender_mac: string;
  readonly sender_ip: string;
  readonly target_mac: string;
  readonly target_ip: string;
}

export interface DissectedIpv4 {
  readonly header_len: number;
  readonly dscp: number;
  readonly ecn: number;
  readonly total_len: number;
  readonly identification: number;
  readonly dont_fragment: boolean;
  readonly more_fragments: boolean;
  readonly fragment_offset: number;
  readonly ttl: number;
  readonly protocol: number;
  readonly src_ip: string;
  readonly dst_ip: string;
  readonly truncated: boolean;
  readonly payload_len: number;
}

export interface DissectedIpv6 {
  readonly traffic_class: number;
  readonly flow_label: number;
  readonly payload_len: number;
  readonly hop_limit: number;
  readonly src_ip: string;
  readonly dst_ip: string;
  readonly ext_header_count: number;
  readonly upper_protocol: number;
  readonly truncated: boolean;
  readonly l4_payload_len: number;
}

export type DissectedNetwork =
  | { readonly Arp: DissectedArp }
  | { readonly Ipv4: DissectedIpv4 }
  | { readonly Ipv6: DissectedIpv6 };

export interface DissectedTcpFlags {
  readonly cwr: boolean;
  readonly ece: boolean;
  readonly urg: boolean;
  readonly ack: boolean;
  readonly psh: boolean;
  readonly rst: boolean;
  readonly syn: boolean;
  readonly fin: boolean;
  readonly raw: number;
}

export interface DissectedTcpOptions {
  readonly mss: number | null;
  readonly wscale: number | null;
  readonly sack_permitted: boolean;
  readonly ts_val: number | null;
  readonly ts_ecr: number | null;
  readonly unknown_count: number;
}

export interface DissectedTcp {
  readonly src_port: number;
  readonly dst_port: number;
  readonly seq: number;
  readonly ack: number;
  readonly data_offset: number;
  readonly header_len: number;
  readonly flags: DissectedTcpFlags;
  readonly window: number;
  readonly options: DissectedTcpOptions;
  readonly payload_len: number;
}

export interface DissectedUdp {
  readonly src_port: number;
  readonly dst_port: number;
  readonly length: number;
  readonly checksum: number;
  readonly header_len: number;
  readonly payload_len: number;
}

export interface DissectedIcmp {
  readonly version: string;
  readonly icmp_type: number;
  readonly code: number;
  readonly checksum: number;
  readonly payload_len: number;
}

export type DissectedTransport =
  | { readonly Tcp: DissectedTcp }
  | { readonly Udp: DissectedUdp }
  | { readonly Icmp: DissectedIcmp };

export interface DissectedDnsQuestion {
  readonly qname: string;
  readonly qtype: number;
  readonly qclass: number;
}

export interface DissectedDnsAnswer {
  readonly name: string;
  readonly rtype: number;
  readonly rclass: number;
  readonly ttl: number;
  readonly value: string;
}

export interface DissectedDnsAnomalies {
  readonly nxdomain: boolean;
  readonly tunnelling_suspected: boolean;
  readonly max_label_len: number;
  readonly max_label_entropy_x100: number;
}

export interface DissectedDns {
  readonly id: number;
  readonly qr: boolean;
  readonly opcode: number;
  readonly aa: boolean;
  readonly tc: boolean;
  readonly rd: boolean;
  readonly ra: boolean;
  readonly rcode: number;
  readonly qdcount: number;
  readonly ancount: number;
  readonly questions: readonly DissectedDnsQuestion[];
  readonly answers: readonly DissectedDnsAnswer[];
  readonly anomalies: DissectedDnsAnomalies;
}

export interface DissectedHttpHeader {
  readonly name: string;
  readonly value: string;
}

export interface DissectedHttp1 {
  readonly kind: string;
  readonly method: string | null;
  readonly target: string | null;
  readonly version: string;
  readonly status_code: number | null;
  readonly reason: string | null;
  readonly headers: readonly DissectedHttpHeader[];
  readonly body_len: number;
}

export interface DissectedQuic {
  readonly fixed_bit: boolean;
  readonly packet_type: string;
  readonly version: number;
  readonly dcid: string;
  readonly scid: string;
  readonly token_len: number;
  readonly payload_len: number;
  readonly pn_offset: number;
  readonly packet_len: number;
}

export type DissectedApp =
  | { readonly Dns: DissectedDns }
  | { readonly Http1: DissectedHttp1 }
  | 'Http2Preface'
  | { readonly Quic: DissectedQuic };

export interface DissectedPacketFlow {
  readonly flow_id: number;
  readonly direction: string;
  readonly tcp_retransmission: boolean;
  readonly tcp_rst: boolean;
}

export interface DissectedDiagnostic {
  readonly layer: string;
  readonly kind: string;
  readonly message: string;
}

export interface DissectedJa4Fingerprint {
  readonly fingerprint: string;
  readonly ja4_a: string;
  readonly ja4_b: string;
  readonly ja4_c: string;
  readonly ja4_b_raw: string;
  readonly ja4_c_raw: string;
}

export interface DissectedJa4sFingerprint {
  readonly fingerprint: string;
  readonly ja4s_a: string;
  readonly ja4s_b: string;
  readonly ja4s_c: string;
  readonly ja4s_c_raw: string;
}

export type DissectedTlsVersion =
  | 'Tls10'
  | 'Tls11'
  | 'Tls12'
  | 'Tls13'
  | { readonly Unknown: number }
  | string;

export type DissectedQuantumPosture =
  | 'PQC_PROTECTED'
  | 'PQC_OFFERED_CLASSICAL_SELECTED'
  | 'CLASSICAL_HNDL_EXPOSED'
  | 'WEAK_OR_DEPRECATED';

export interface DissectedPostureReport {
  readonly posture: DissectedQuantumPosture;
  readonly is_quic: boolean;
  readonly negotiated_version: DissectedTlsVersion | null;
  readonly selected_cipher_suite: number | null;
  readonly client_offered_kems: readonly string[];
  readonly server_selected_kem: string | null;
  readonly client_offered_sigs: readonly string[];
  readonly cert_pqc_sigs: readonly string[];
  readonly has_pqc_kem_negotiated: boolean;
  readonly has_pqc_signature: boolean;
  readonly is_hybrid_kem: boolean;
  readonly is_draft_kem: boolean;
  readonly weak_reasons: readonly string[];
}

export interface DissectedTlsSummary {
  readonly transport: string;
  readonly ja4: DissectedJa4Fingerprint | null;
  readonly ja4s: DissectedJa4sFingerprint | null;
  readonly posture: DissectedPostureReport;
  readonly sni: string | null;
  readonly alpn: string | null;
  readonly tls_version: DissectedTlsVersion | null;
  readonly pqc_key_exchange: string | null;
  readonly certificate_count: number;
}

export interface DissectedPacket {
  readonly meta: PacketMeta;
  readonly bytes: Uint8Array;
  readonly link: DissectedLink | null;
  readonly network: DissectedNetwork | null;
  readonly transport: DissectedTransport | null;
  readonly app: DissectedApp | null;
  readonly flow: DissectedPacketFlow | null;
  readonly tls: DissectedTlsSummary | null;
  readonly diagnostics: readonly DissectedDiagnostic[];
}

export interface DissectedTcpAnomalies {
  readonly retransmission: boolean;
  readonly out_of_order: boolean;
  readonly rst_abort: boolean;
  readonly syn_only_scan: boolean;
}

export interface DissectedSession {
  readonly flow_id: number;
  readonly proto: number;
  readonly initiator_ip: string;
  readonly initiator_port: number;
  readonly responder_ip: string;
  readonly responder_port: number;
  readonly packet_count: number;
  readonly byte_count: number;
  readonly fwd_packets: number;
  readonly fwd_bytes: number;
  readonly rev_packets: number;
  readonly rev_bytes: number;
  readonly start_ts_ns: number;
  readonly end_ts_ns: number;
  readonly duration_ns: number;
  readonly anomalies: DissectedTcpAnomalies;
  readonly tls: DissectedTlsSummary | null;
}

export interface DissectedCapture {
  readonly index: CaptureIndex;
  readonly packets: readonly DissectedPacket[];
  readonly sessions: readonly DissectedSession[];
}

export interface WorkerParseRequest {
  readonly id: number;
  readonly type: 'parse';
  readonly buffer: ArrayBuffer;
}

export interface WorkerDissectRequest {
  readonly id: number;
  readonly type: 'dissect';
  readonly buffer: ArrayBuffer;
}

export type WorkerRequest = WorkerParseRequest | WorkerDissectRequest;

export type WorkerResponse =
  | {
      readonly id: number;
      readonly type?: 'parse';
      readonly ok: true;
      readonly result: CaptureIndex;
    }
  | {
      readonly id: number;
      readonly type: 'dissect';
      readonly ok: true;
      readonly result: DissectedCapture;
    }
  | {
      readonly id: number;
      readonly ok: false;
      readonly error: SerializedError;
    };
