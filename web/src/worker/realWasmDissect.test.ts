import { readFile } from 'node:fs/promises';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import type { DissectionNode } from '../components/inspector/index.ts';
import {
  computePostureSummary,
  type PostureSessionRecord,
} from '../components/posture/index.ts';
import { SAMPLE_CAPTURES } from '../samples/index.ts';
import { SHOWCASE_PACKET_COUNT } from '../samples/multiAsnShowcase.ts';
import { buildDatasetFromDissectedCapture } from './datasetAdapter.ts';
import {
  dissectCaptureWithAbi,
  validateWasmExports,
  type WasmAbiExports,
} from './wasmAbi.ts';

const HERE = dirname(fileURLToPath(import.meta.url));
const WASM_PATH = resolve(HERE, '../../public/wasm/wasmshark.wasm');

async function loadRealWasmExports(): Promise<WasmAbiExports> {
  let wasmBytes: Uint8Array;
  try {
    wasmBytes = await readFile(WASM_PATH);
  } catch (err) {
    const code =
      typeof err === 'object' && err !== null && 'code' in err
        ? (err as { code?: unknown }).code
        : undefined;
    if (code === 'ENOENT') {
      throw new Error(
        `Missing compiled WASM binary at ${WASM_PATH}. Build it first with ./scripts/build-wasm.sh`,
      );
    }
    throw err;
  }
  const { instance } = (await WebAssembly.instantiate(
    wasmBytes.buffer.slice(
      wasmBytes.byteOffset,
      wasmBytes.byteOffset + wasmBytes.byteLength,
    ),
    {},
  )) as unknown as WebAssembly.WebAssemblyInstantiatedSource;
  return validateWasmExports(instance.exports);
}

function assertBoundedNodes(
  nodes: readonly DissectionNode[],
  byteLength: number,
): void {
  for (const node of nodes) {
    expect(node.offset).toBeGreaterThanOrEqual(0);
    expect(node.length).toBeGreaterThanOrEqual(0);
    expect(node.offset + node.length).toBeLessThanOrEqual(byteLength);
    if (node.children) {
      assertBoundedNodes(node.children, byteLength);
    }
  }
}

describe('real wasmshark.wasm dissect_capture integration', () => {
  it('dissects dns-http-pcap and dns-http-pcapng into 8 packets with IPs, ports, protocols, TCP flags, raw bytes, and streams', async () => {
    const exports = await loadRealWasmExports();

    for (const sampleId of ['dns-http-pcap', 'dns-http-pcapng'] as const) {
      const sample = SAMPLE_CAPTURES.find((s) => s.id === sampleId);
      expect(sample).toBeDefined();

      const captureBytes = sample!.generate();
      const dissected = dissectCaptureWithAbi(exports, captureBytes);
      const dataset = buildDatasetFromDissectedCapture(dissected);

      expect(dissected.packets).toHaveLength(8);
      expect(dataset.packets).toHaveLength(8);
      expect(dataset.streams.length).toBeGreaterThanOrEqual(2);

      const protocols = new Set<string>();
      let sawTcpFlags = false;

      for (const pkt of dataset.packets) {
        expect(pkt.row.srcIp.length).toBeGreaterThan(0);
        expect(pkt.row.dstIp.length).toBeGreaterThan(0);
        expect(pkt.row.srcPort).toBeGreaterThan(0);
        expect(pkt.row.dstPort).toBeGreaterThan(0);
        expect(pkt.bytes.byteLength).toBeGreaterThan(0);
        protocols.add(pkt.row.protocol);
        assertBoundedNodes(pkt.dissection, pkt.bytes.byteLength);
        if (/\[(SYN|ACK|FIN|PSH|RST)/.test(pkt.row.info)) {
          sawTcpFlags = true;
        }
      }

      expect(protocols.has('DNS')).toBe(true);
      expect(protocols.has('TCP')).toBe(true);
      expect(protocols.has('HTTP')).toBe(true);
      expect(sawTcpFlags).toBe(true);
      expect(dataset.streams.some((s) => s.turns.length > 0)).toBe(true);
    }
  });

  it('dissects multi-asn-pqc-showcase into 36 packets with PQC and classical posture sessions', async () => {
    const exports = await loadRealWasmExports();
    const sample = SAMPLE_CAPTURES.find(
      (s) => s.id === 'multi-asn-pqc-showcase',
    );
    expect(sample).toBeDefined();

    const dissected = dissectCaptureWithAbi(exports, sample!.generate());
    const dataset = buildDatasetFromDissectedCapture(dissected);

    expect(dissected.packets).toHaveLength(SHOWCASE_PACKET_COUNT);
    expect(dataset.packets).toHaveLength(SHOWCASE_PACKET_COUNT);
    expect(dataset.streams.length).toBeGreaterThan(0);

    const protocols = new Set<string>();
    let sawFormattedTcpFlags = false;

    for (const pkt of dataset.packets) {
      expect(pkt.row.srcIp.length).toBeGreaterThan(0);
      expect(pkt.row.dstIp.length).toBeGreaterThan(0);
      expect(pkt.bytes.byteLength).toBeGreaterThan(0);
      protocols.add(pkt.row.protocol);
      assertBoundedNodes(pkt.dissection, pkt.bytes.byteLength);
      if (/\[(SYN|ACK|FIN|PSH|RST)/.test(pkt.row.info)) {
        sawFormattedTcpFlags = true;
      }
    }

    for (const expectedProto of ['TCP', 'TLS', 'QUIC', 'DNS'] as const) {
      expect(protocols.has(expectedProto)).toBe(true);
    }
    expect(sawFormattedTcpFlags).toBe(true);
    expect(dataset.streams.some((s) => s.turns.length > 0)).toBe(true);

    const postureSessions: PostureSessionRecord[] = dataset.streams
      .filter((s) => s.tls?.posture !== undefined)
      .map((s) => ({
        sessionId: s.sessionId,
        tlsPosture: s.tls!.posture!,
        ja4: s.tls?.ja4,
      }));

    const summary = computePostureSummary(postureSessions);
    expect(summary.pqcProtectedCount).toBeGreaterThan(0);
    expect(summary.classicalExposedCount).toBeGreaterThan(0);
  });
});
