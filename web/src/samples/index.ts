import { createDnsHttpPackets } from './frames.ts';
import { buildPcap } from './pcapBuilder.ts';
import { buildPcapng } from './pcapngBuilder.ts';

export type SampleFormat = 'pcap' | 'pcapng';

export interface SampleCapture {
  readonly id: string;
  readonly name: string;
  readonly filename: string;
  readonly format: SampleFormat;
  readonly description: string;
  generate(): Uint8Array;
}

/** Deterministic catalog of built-in synthetic sample captures. */
//bsq:future-use gofastercloud/wasmshark#26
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
];

/** Looks up a sample capture by its stable identifier. */
//bsq:future-use gofastercloud/wasmshark#26
export function getSampleById(id: string): SampleCapture | undefined {
  return SAMPLE_CAPTURES.find((sample) => sample.id === id);
}
