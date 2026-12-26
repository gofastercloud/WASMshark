import { createDnsHttpPackets } from './frames.ts';
import {
  SHOWCASE_PACKET_COUNT,
  SHOWCASE_SCENARIO_HIGHLIGHTS,
  createMultiAsnShowcasePackets,
} from './multiAsnShowcase.ts';
import { buildPcap } from './pcapBuilder.ts';
import { buildPcapng } from './pcapngBuilder.ts';

export type SampleFormat = 'pcap' | 'pcapng';

export interface SampleCapture {
  readonly id: string;
  readonly name: string;
  readonly filename: string;
  readonly format: SampleFormat;
  readonly description: string;
  readonly packetCount?: number;
  readonly highlights?: readonly string[];
  generate(): Uint8Array;
}

/** Deterministic catalog of built-in synthetic sample captures. */
export const SAMPLE_CAPTURES: readonly SampleCapture[] = [
  {
    id: 'dns-http-pcap',
    name: 'DNS + HTTP Exchange (PCAP)',
    filename: 'dns-http.pcap',
    format: 'pcap',
    description: '8-packet deterministic DNS lookup, TCP handshake, HTTP GET/200, and teardown in libpcap format.',
    generate: () => buildPcap(createDnsHttpPackets()),
  },
  {
    id: 'dns-http-pcapng',
    name: 'DNS + HTTP Exchange (PCAPNG)',
    filename: 'dns-http.pcapng',
    format: 'pcapng',
    description: '8-packet deterministic DNS lookup, TCP handshake, HTTP GET/200, and teardown in PCAPNG format.',
    generate: () => buildPcapng(createDnsHttpPackets()),
  },
  {
    id: 'multi-asn-pqc-showcase',
    name: 'Multi-ASN PQC & Anomaly Showcase (PCAPNG)',
    filename: 'multi-asn-pqc-showcase.pcapng',
    format: 'pcapng',
    packetCount: SHOWCASE_PACKET_COUNT,
    highlights: SHOWCASE_SCENARIO_HIGHLIGHTS,
    description:
      `${SHOWCASE_PACKET_COUNT}-packet multi-ASN showcase: X25519MLKEM768 TLS 1.3 (PQC_PROTECTED), QUIC v1, classical TLS 1.2 ECDHE (HNDL-exposed), DNS tunnelling/NXDOMAIN anomaly, and weak TLS 1.0 + TCP retransmit/RST burst.`,
    generate: () => buildPcapng(createMultiAsnShowcasePackets()),
  },
];

/** Looks up a sample capture by its stable identifier. */
export function getSampleById(id: string): SampleCapture | undefined {
  return SAMPLE_CAPTURES.find((sample) => sample.id === id);
}
