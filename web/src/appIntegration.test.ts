import { describe, expect, it, vi } from 'vitest';
import { LocalAiClient, type LocalAiWorkerLike } from './ai/runtime/index.ts';
import { createApp, MAX_VIZ3D_PACKETS, toVizPacketInputs, type WorkspaceDataset } from './App.ts';
import { AsnResolver } from './asn/index.ts';
import { createMockDoc, MockElement } from './components/mockDom.ts';
import { createDnsHttpPackets, type SamplePacket } from './samples/frames.ts';
import { createMultiAsnShowcasePackets } from './samples/multiAsnShowcase.ts';
import type { WasmWorkerClient } from './worker/client.ts';
import type {
  CaptureIndex,
  DissectedApp,
  DissectedCapture,
  DissectedPacket,
  DissectedSession,
} from './worker/types.ts';

function ipv4FromFrame(frame: Uint8Array, offset: number): string {
  return `${frame[offset]}.${frame[offset + 1]}.${frame[offset + 2]}.${frame[offset + 3]}`;
}

function macFromFrame(frame: Uint8Array, offset: number): string {
  return Array.from(frame.subarray(offset, offset + 6))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join(':');
}

function buildDissectedFromFrames(
  format: 'pcap' | 'pcapng',
  rawFrames: readonly SamplePacket[],
  kind: 'showcase' | 'dns-http',
): DissectedCapture {
  const packets: DissectedPacket[] = rawFrames.map((f, index): DissectedPacket => {
    const frameBytes = f.frame;
    const view = new DataView(frameBytes.buffer, frameBytes.byteOffset, frameBytes.byteLength);
    const ipProto = frameBytes[14 + 9]!;
    const ihl = (frameBytes[14]! & 0x0f) * 4;
    const srcIp = ipv4FromFrame(frameBytes, 14 + 12);
    const dstIp = ipv4FromFrame(frameBytes, 14 + 16);
    const l4Off = 14 + ihl;
    const srcPort = view.getUint16(l4Off, false);
    const dstPort = view.getUint16(l4Off + 2, false);

    const base: DissectedPacket = {
      meta: {
        index,
        tsSec: f.tsSec,
        tsNsec: f.tsUsec * 1000,
        capLen: frameBytes.byteLength,
        origLen: frameBytes.byteLength,
        dataOffset: 0,
        linkType: 1,
        interfaceId: 0,
      },
      link: {
        kind: 'Ethernet',
        src_mac: macFromFrame(frameBytes, 6),
        dst_mac: macFromFrame(frameBytes, 0),
        vlan_count: 0,
        outer_vlan: null,
        inner_vlan: null,
        ethertype: 0x0800,
        header_len: 14,
      },
      network: {
        Ipv4: {
          header_len: ihl,
          dscp: 0,
          ecn: 0,
          total_len: frameBytes.byteLength - 14,
          identification: 1,
          dont_fragment: true,
          more_fragments: false,
          fragment_offset: 0,
          ttl: 64,
          protocol: ipProto,
          src_ip: srcIp,
          dst_ip: dstIp,
          truncated: false,
          payload_len: frameBytes.byteLength - l4Off,
        },
      },
      transport:
        ipProto === 6
          ? {
              Tcp: {
                src_port: srcPort,
                dst_port: dstPort,
                seq: view.getUint32(l4Off + 4, false),
                ack: view.getUint32(l4Off + 8, false),
                data_offset: 5,
                header_len: 20,
                flags: {
                  cwr: false,
                  ece: false,
                  urg: false,
                  ack: (frameBytes[l4Off + 13]! & 0x10) !== 0,
                  psh: (frameBytes[l4Off + 13]! & 0x08) !== 0,
                  rst: (frameBytes[l4Off + 13]! & 0x04) !== 0,
                  syn: (frameBytes[l4Off + 13]! & 0x02) !== 0,
                  fin: (frameBytes[l4Off + 13]! & 0x01) !== 0,
                  raw: frameBytes[l4Off + 13]!,
                },
                window: 65535,
                options: {
                  mss: null,
                  wscale: null,
                  sack_permitted: false,
                  ts_val: null,
                  ts_ecr: null,
                  unknown_count: 0,
                },
                payload_len: Math.max(0, frameBytes.byteLength - (l4Off + 20)),
              },
            }
          : {
              Udp: {
                src_port: srcPort,
                dst_port: dstPort,
                length: frameBytes.byteLength - l4Off,
                checksum: 0,
                header_len: 8,
                payload_len: Math.max(0, frameBytes.byteLength - (l4Off + 8)),
              },
            },
      flow: null,
      tls: null,
      app: null,
      diagnostics: [],
      bytes: frameBytes,
    };

    if (kind === 'dns-http') {
      if (index <= 1) {
        const dnsApp: DissectedApp = {
          Dns: {
            id: 0x1234,
            qr: index === 1,
            opcode: 0,
            aa: false,
            tc: false,
            rd: true,
            ra: index === 1,
            rcode: 0,
            qdcount: 1,
            ancount: index === 1 ? 1 : 0,
            questions: [{ qname: 'example.com', qtype: 1, qclass: 1 }],
            answers:
              index === 1
                ? [{ name: 'example.com', rtype: 1, rclass: 1, ttl: 300, value: '203.0.113.80' }]
                : [],
            anomalies: {
              nxdomain: false,
              tunnelling_suspected: false,
              max_label_len: 7,
              max_label_entropy_x100: 280,
            },
          },
        };
        return {
          ...base,
          flow: {
            flow_id: 1,
            direction: index === 0 ? 'initiator_to_responder' : 'responder_to_initiator',
            tcp_retransmission: false,
            tcp_rst: false,
          },
          app: dnsApp,
        };
      }
      const isHttpReq = index === 5;
      const isHttpResp = index === 6;
      const httpApp: DissectedApp | null = isHttpReq
        ? {
            Http1: {
              kind: 'request',
              method: 'GET',
              target: '/',
              version: 'HTTP/1.1',
              status_code: null,
              reason: null,
              headers: [{ name: 'Host', value: 'example.com' }],
              body_len: 0,
            },
          }
        : isHttpResp
          ? {
              Http1: {
                kind: 'response',
                method: null,
                target: null,
                version: 'HTTP/1.1',
                status_code: 200,
                reason: 'OK',
                headers: [{ name: 'Content-Length', value: '2' }],
                body_len: 2,
              },
            }
          : null;
      return {
        ...base,
        flow: {
          flow_id: 2,
          direction: index === 4 || isHttpResp ? 'responder_to_initiator' : 'initiator_to_responder',
          tcp_retransmission: false,
          tcp_rst: false,
        },
        app: httpApp,
      };
    }

    // Showcase packet mapping by endpoint/protocol
    if (srcIp === '23.45.67.89' || dstIp === '23.45.67.89') {
      const isRst = (frameBytes[l4Off + 13]! & 0x04) !== 0;
      return {
        ...base,
        flow: {
          flow_id: 5,
          direction: 'initiator_to_responder',
          tcp_retransmission: !isRst,
          tcp_rst: isRst,
        },
      };
    }

    if (srcPort === 443 || dstPort === 443) {
      if (ipProto === 17) {
        const quicApp: DissectedApp = {
          Quic: {
            fixed_bit: true,
            packet_type: 'Initial',
            version: 1,
            dcid: '0001020304050607',
            scid: '08090a0b0c0d0e0f',
            token_len: 0,
            payload_len: 64,
            pn_offset: 32,
            packet_len: 96,
          },
        };
        return {
          ...base,
          flow: {
            flow_id: 2,
            direction: srcPort === 443 ? 'responder_to_initiator' : 'initiator_to_responder',
            tcp_retransmission: false,
            tcp_rst: false,
          },
          tls: {
            transport: 'Quic',
            tls_version: 'Tls13',
            sni: 'quic.google.example',
            alpn: 'h3',
            pqc_key_exchange: 'X25519MLKEM768',
            certificate_count: 1,
            ja4s: null,
            ja4: {
              fingerprint: 'q13d0302h3_55b375c5d22e_000000000000',
              ja4_a: 'q13d0302h3',
              ja4_b: '55b375c5d22e',
              ja4_c: '000000000000',
              ja4_b_raw: '1301,1302,1303',
              ja4_c_raw: '0000,0010',
            },
            posture: {
              posture: 'PQC_PROTECTED',
              is_quic: true,
              negotiated_version: 'Tls13',
              selected_cipher_suite: 0x1301,
              client_offered_kems: ['X25519MLKEM768'],
              server_selected_kem: 'X25519MLKEM768',
              client_offered_sigs: [],
              cert_pqc_sigs: [],
              has_pqc_kem_negotiated: true,
              has_pqc_signature: false,
              is_hybrid_kem: true,
              is_draft_kem: false,
              weak_reasons: [],
            },
          },
          app: quicApp,
        };
      }
      if (
        dstIp === '52.16.10.20' ||
        srcIp === '52.16.10.20' ||
        dstIp === '151.101.65.69' ||
        srcIp === '151.101.65.69'
      ) {
        return {
          ...base,
          flow: {
            flow_id: 3,
            direction: srcPort === 443 ? 'responder_to_initiator' : 'initiator_to_responder',
            tcp_retransmission: false,
            tcp_rst: false,
          },
          tls: {
            transport: 'Tcp',
            tls_version: 'Tls12',
            sni: 'legacy-bank.example',
            alpn: 'http/1.1',
            pqc_key_exchange: null,
            certificate_count: 1,
            ja4s: null,
            ja4: {
              fingerprint: 't12d1516h2_deadbeef1234_000000000000',
              ja4_a: 't12d1516h2',
              ja4_b: 'deadbeef1234',
              ja4_c: '000000000000',
              ja4_b_raw: 'c02f',
              ja4_c_raw: '0000',
            },
            posture: {
              posture: 'CLASSICAL_HNDL_EXPOSED',
              is_quic: false,
              negotiated_version: 'Tls12',
              selected_cipher_suite: 0xc02f,
              client_offered_kems: ['x25519'],
              server_selected_kem: 'x25519',
              client_offered_sigs: [],
              cert_pqc_sigs: [],
              has_pqc_kem_negotiated: false,
              has_pqc_signature: false,
              is_hybrid_kem: false,
              is_draft_kem: false,
              weak_reasons: ['no_pqc_kex'],
            },
          },
        };
      }
      return {
        ...base,
        flow: {
          flow_id: 1,
          direction: srcPort === 443 ? 'responder_to_initiator' : 'initiator_to_responder',
          tcp_retransmission: false,
          tcp_rst: false,
        },
        tls: {
          transport: 'Tcp',
          tls_version: 'Tls13',
          sni: 'pqc-api.cloudflare.example',
          alpn: 'h2',
          pqc_key_exchange: 'X25519MLKEM768',
          certificate_count: 1,
          ja4s: null,
          ja4: {
            fingerprint: 't13d1516h2_8daaf6152771_e5627efa2ab1',
            ja4_a: 't13d1516h2',
            ja4_b: '8daaf6152771',
            ja4_c: 'e5627efa2ab1',
            ja4_b_raw: '1301,1302',
            ja4_c_raw: '0000,0033',
          },
          posture: {
            posture: 'PQC_PROTECTED',
            is_quic: false,
            negotiated_version: 'Tls13',
            selected_cipher_suite: 0x1302,
            client_offered_kems: ['X25519MLKEM768'],
            server_selected_kem: 'X25519MLKEM768',
            client_offered_sigs: [],
            cert_pqc_sigs: [],
            has_pqc_kem_negotiated: true,
            has_pqc_signature: false,
            is_hybrid_kem: true,
            is_draft_kem: false,
            weak_reasons: [],
          },
        },
      };
    }

    if (srcPort === 53 || dstPort === 53) {
      const dnsApp: DissectedApp = {
        Dns: {
          id: 0x4455,
          qr: srcPort === 53,
          opcode: 0,
          aa: false,
          tc: false,
          rd: true,
          ra: srcPort === 53,
          rcode: 3,
          qdcount: 1,
          ancount: 0,
          questions: [
            {
              qname: 'aGVsbG8tdGhpcy1pcy1hLXZlcnktbG9uZy1kbnMtdHVubmVsLWxhYmVs.exfil.example',
              qtype: 16,
              qclass: 1,
            },
          ],
          answers: [],
          anomalies: {
            nxdomain: true,
            tunnelling_suspected: true,
            max_label_len: 58,
            max_label_entropy_x100: 410,
          },
        },
      };
      return {
        ...base,
        flow: {
          flow_id: 4,
          direction: srcPort === 53 ? 'responder_to_initiator' : 'initiator_to_responder',
          tcp_retransmission: false,
          tcp_rst: false,
        },
        app: dnsApp,
      };
    }

    const isRst = (frameBytes[l4Off + 13]! & 0x04) !== 0;
    return {
      ...base,
      flow: {
        flow_id: 5,
        direction: 'initiator_to_responder',
        tcp_retransmission: !isRst,
        tcp_rst: isRst,
      },
    };
  });

  const sessionMap = new Map<number, DissectedPacket[]>();
  for (const pkt of packets) {
    const fid = pkt.flow?.flow_id ?? pkt.meta.index + 1;
    const list = sessionMap.get(fid) ?? [];
    list.push(pkt);
    sessionMap.set(fid, list);
  }

  const sessions: DissectedSession[] = [...sessionMap.entries()].map(
    ([flowId, flowPkts]) => {
      const first = flowPkts[0]!;
      const last = flowPkts[flowPkts.length - 1]!;
      const ip = first.network && 'Ipv4' in first.network ? first.network.Ipv4 : null;
      const tcp = first.transport && 'Tcp' in first.transport ? first.transport.Tcp : null;
      const udp = first.transport && 'Udp' in first.transport ? first.transport.Udp : null;
      const tlsPkt = flowPkts.find((p) => p.tls !== null);
      const fwdPkts = flowPkts.filter((p) => p.flow?.direction !== 'responder_to_initiator');
      const revPkts = flowPkts.filter((p) => p.flow?.direction === 'responder_to_initiator');
      const startNs = first.meta.tsSec * 1_000_000_000 + first.meta.tsNsec;
      const endNs = last.meta.tsSec * 1_000_000_000 + last.meta.tsNsec;
      return {
        flow_id: flowId,
        proto: ip?.protocol ?? 6,
        initiator_ip: ip?.src_ip ?? '0.0.0.0',
        initiator_port: tcp?.src_port ?? udp?.src_port ?? 0,
        responder_ip: ip?.dst_ip ?? '0.0.0.0',
        responder_port: tcp?.dst_port ?? udp?.dst_port ?? 0,
        packet_count: flowPkts.length,
        byte_count: flowPkts.reduce((sum, p) => sum + p.meta.capLen, 0),
        fwd_packets: fwdPkts.length,
        fwd_bytes: fwdPkts.reduce((sum, p) => sum + p.meta.capLen, 0),
        rev_packets: revPkts.length,
        rev_bytes: revPkts.reduce((sum, p) => sum + p.meta.capLen, 0),
        start_ts_ns: startNs,
        end_ts_ns: endNs,
        duration_ns: Math.max(0, endNs - startNs),
        anomalies: {
          retransmission: flowPkts.some((p) => p.flow?.tcp_retransmission === true),
          out_of_order: false,
          rst_abort: flowPkts.some((p) => p.flow?.tcp_rst === true),
          syn_only_scan: false,
        },
        tls: tlsPkt?.tls ?? null,
      };
    },
  );

  return {
    index: {
      format,
      packetCount: packets.length,
      truncated: false,
      packets: packets.map((p) => p.meta),
    },
    packets,
    sessions,
  };
}

function createIndexFromFrames(
  format: 'pcap' | 'pcapng',
  rawFrames: readonly SamplePacket[],
): CaptureIndex {
  return {
    format,
    packetCount: rawFrames.length,
    truncated: false,
    packets: rawFrames.map((f, index) => ({
      index,
      tsSec: f.tsSec,
      tsNsec: f.tsUsec * 1000,
      capLen: f.frame.byteLength,
      origLen: f.frame.byteLength,
      dataOffset: 0,
      linkType: 1,
      interfaceId: 0,
    })),
  };
}

async function flushMicrotasks(): Promise<void> {
  await Promise.resolve();
  await Promise.resolve();
  await Promise.resolve();
}

describe('App live dissection & AI insight integration', () => {
  it('loads multi-asn-pqc-showcase in one click, renders L2-L7/TLS/PQC/JA4 across all panes, and never auto-downloads AI weights', async () => {
    const doc = createMockDoc();
    const container = new MockElement('div');
    const workerFactory = vi.fn(() => ({
      onmessage: null,
      onerror: null,
      postMessage: vi.fn(),
      terminate: vi.fn(),
    }) as unknown as LocalAiWorkerLike);
    const aiClient = new LocalAiClient({ workerFactory });
    const enableSpy = vi.spyOn(aiClient, 'enableLocalAI');
    const fetchSpy = vi.fn();
    vi.stubGlobal('fetch', fetchSpy);

    try {
      const showcaseFrames = createMultiAsnShowcasePackets();
      const showcaseDissected = buildDissectedFromFrames(
        'pcapng',
        showcaseFrames,
        'showcase',
      );

      const parseCapture = vi.fn(async () => showcaseDissected.index);
      const dissectCapture = vi.fn(async () => showcaseDissected);
      const client: Pick<WasmWorkerClient, 'parseCapture' | 'dissectCapture'> = {
        parseCapture,
        dissectCapture,
      };

      const app = createApp(container as unknown as HTMLElement, {
        doc,
        client,
        aiClient,
      });

      const root = app.root as unknown as MockElement;

      // Invariant: zero auto-download or network requests on mount
      expect(enableSpy).not.toHaveBeenCalled();
      expect(workerFactory).not.toHaveBeenCalled();
      expect(fetchSpy).not.toHaveBeenCalled();
      expect(app.aiControls.getStatus().state).toBe('idle');

      // One-click sample load: multi-asn-pqc-showcase
      const showcaseBtn = root.findAll(
        (el) => el.getAttribute('data-sample-id') === 'multi-asn-pqc-showcase',
      )[0]!;
      expect(showcaseBtn).toBeDefined();
      showcaseBtn.click();
      await flushMicrotasks();

      expect(dissectCapture).toHaveBeenCalledTimes(1);
      expect(parseCapture).not.toHaveBeenCalled();
      expect(enableSpy).not.toHaveBeenCalled();
      expect(fetchSpy).not.toHaveBeenCalled();

      // PacketTable has real decoded L2-L7 rows (no 0.0.0.0 placeholders)
      const packets = app.getFilteredPackets();
      expect(packets.length).toBe(showcaseFrames.length);
      expect(packets.some((p) => p.row.srcIp === '0.0.0.0')).toBe(false);

      const tableRoot = root.findAll((el) =>
        el.classList.contains('inspector-packet-table'),
      )[0]!;
      expect(tableRoot.textContent).not.toContain('0.0.0.0');
      expect(tableRoot.textContent).toContain('TLS');
      expect(tableRoot.textContent).toContain('QUIC');
      expect(packets.some((p) => p.row.protocol === 'DNS')).toBe(true);

      // PqcPostureBar renders real PQC + HNDL-exposed counts and JA4 chips
      const postureRoot = app.postureBar.root as unknown as MockElement;
      expect(postureRoot.textContent).toContain('t13d1516h2_8daaf6152771_e5627efa2ab1');
      expect(postureRoot.textContent).toContain('t12d1516h2_deadbeef1234_000000000000');

      // Viz3dViewport receives real packets
      expect(app.viz3dViewport.getGraph().nodes.length).toBeGreaterThan(0);
      expect(app.viz3dViewport.getGraph().conduits.length).toBeGreaterThan(0);

      // Select PQC TLS 1.3 packet -> DissectionTree, HexViewer, SessionStreamFollower, SessionInsightPanel
      const pqcIdx = packets.find((p) => p.sessionId === '1')!.row.index;
      app.selectPacket(pqcIdx);
      await flushMicrotasks();

      const treeRoot = root.findAll((el) =>
        el.classList.contains('inspector-dissection-tree'),
      )[0]!;
      const hexRoot = root.findAll((el) =>
        el.classList.contains('inspector-hex-viewer'),
      )[0]!;
      const streamRoot = app.streamFollower.root as unknown as MockElement;
      const insightRoot = app.insightPanel.root as unknown as MockElement;

      expect(treeRoot.textContent).toContain('TLS');
      expect(hexRoot.textContent).toContain('00000000');
      expect(streamRoot.textContent).toContain('X25519MLKEM768');
      expect(streamRoot.textContent).toContain('pqc-api.cloudflare.example');
      expect(insightRoot.textContent).toContain('PQC-Secured API');
      expect(insightRoot.textContent).toContain('Heuristic');

      // Select classical TLS 1.2 packet -> HNDL-Exposed Legacy TLS + one-click filter chip
      const legacyIdx = packets.find((p) => p.sessionId === '3')!.row.index;
      app.selectPacket(legacyIdx);
      await flushMicrotasks();

      expect(insightRoot.textContent).toContain('HNDL-Exposed Legacy TLS');
      const filterChip = insightRoot.findAll((el) =>
        el.classList.contains('ai-filter-chip'),
      )[0]!;
      filterChip.click();
      expect(app.getFilteredPackets().length).toBeGreaterThan(0);
      expect(app.getFilteredPackets().length).toBeLessThan(packets.length);

      // Clear filter and verify DNS anomaly + Retransmit/RST insights
      app.applyFilter('');
      const dnsIdx = packets.find((p) => p.sessionId === '4')!.row.index;
      app.selectPacket(dnsIdx);
      await flushMicrotasks();
      expect(insightRoot.textContent).toContain('Suspicious DNS / High Entropy');

      const rstIdx = packets.find((p) => p.sessionId === '5')!.row.index;
      app.selectPacket(rstIdx);
      await flushMicrotasks();
      expect(insightRoot.textContent).toContain('Retransmit / Reset Anomaly');

      app.dispose();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('loads dns-http-pcap in one click and renders real DNS + HTTP dissection and insights', async () => {
    const doc = createMockDoc();
    const container = new MockElement('div');
    const dnsHttpFrames = createDnsHttpPackets();
    const dnsHttpDissected = buildDissectedFromFrames(
      'pcap',
      dnsHttpFrames,
      'dns-http',
    );

    const app = createApp(container as unknown as HTMLElement, {
      doc,
      client: {
        parseCapture: vi.fn(async () => dnsHttpDissected.index),
        dissectCapture: vi.fn(async () => dnsHttpDissected),
      },
      aiClient: new LocalAiClient({
        workerFactory: () =>
          ({
            onmessage: null,
            onerror: null,
            postMessage: vi.fn(),
            terminate: vi.fn(),
          }) as unknown as LocalAiWorkerLike,
      }),
    });

    const root = app.root as unknown as MockElement;
    const dnsHttpBtn = root.findAll(
      (el) => el.getAttribute('data-sample-id') === 'dns-http-pcap',
    )[0]!;
    dnsHttpBtn.click();
    await flushMicrotasks();

    const packets = app.getFilteredPackets();
    expect(packets.length).toBe(dnsHttpFrames.length);
    expect(packets.some((p) => p.row.protocol === 'DNS')).toBe(true);
    expect(packets.some((p) => p.row.protocol === 'HTTP')).toBe(true);
    expect(packets.some((p) => p.row.srcIp === '0.0.0.0')).toBe(false);

    const httpIdx = packets.find((p) => p.row.protocol === 'HTTP')!.row.index;
    app.selectPacket(httpIdx);
    await flushMicrotasks();

    const streamRoot = app.streamFollower.root as unknown as MockElement;
    expect(streamRoot.textContent).toContain('GET /status HTTP/1.1');
    expect(app.insightPanel.getInsight()?.source).toBe('heuristic');

    app.dispose();
  });

  it('falls back to buildDatasetFromCaptureIndex when client only provides parseCapture', async () => {
    const doc = createMockDoc();
    const container = new MockElement('div');
    const dnsHttpFrames = createDnsHttpPackets();
    const indexOnly = createIndexFromFrames('pcap', dnsHttpFrames);
    const parseCapture = vi.fn(async () => indexOnly);

    const app = createApp(container as unknown as HTMLElement, {
      doc,
      client: { parseCapture },
    });

    const root = app.root as unknown as MockElement;
    const dnsHttpBtn = root.findAll(
      (el) => el.getAttribute('data-sample-id') === 'dns-http-pcap',
    )[0]!;
    dnsHttpBtn.click();
    await flushMicrotasks();

    expect(parseCapture).toHaveBeenCalledTimes(1);
    const packets = app.getFilteredPackets();
    expect(packets.length).toBe(dnsHttpFrames.length);
    expect(packets[0]!.row.srcIp).toBe('0.0.0.0');

    app.dispose();
  });

  it('renders the WASMshark logo inside the shared .app-header', () => {
    const doc = createMockDoc();
    const container = new MockElement('div');
    const app = createApp(container as unknown as HTMLElement, { doc });

    const root = app.root as unknown as MockElement;
    const header = root.findAll((el) => el.classList.contains('app-header'))[0];
    expect(header).toBeDefined();

    const logos = header!.findAll(
      (el) => el.tagName === 'IMG' && el.classList.contains('app-logo'),
    );
    expect(logos).toHaveLength(1);
    const logo = logos[0]!;
    expect(logo.getAttribute('src')).toBe('/wasmshark-logo.png');
    expect(logo.getAttribute('alt')).toBe('');
    expect(logo.getAttribute('width')).toBe('36');
    expect(logo.getAttribute('height')).toBe('36');

    app.dispose();
  });
});

describe('App cockpit header, popovers, shortcuts, and View Transitions', () => {
  function mountShowcaseApp(opts: {
    withStartViewTransition?: boolean;
    reducedMotion?: boolean;
  } = {}) {
    const doc = createMockDoc() as unknown as Document & {
      startViewTransition?: (cb: () => void) => { finished: Promise<void> };
      activeElement: MockElement | null;
      dispatchEvent: (evt: Record<string, unknown>) => void;
    };
    const startViewTransitionSpy = vi.fn((cb: () => void) => {
      cb();
      return { finished: Promise.resolve() };
    });
    if (opts.withStartViewTransition) {
      (doc as unknown as { startViewTransition: unknown }).startViewTransition =
        startViewTransitionSpy;
    }
    if (opts.reducedMotion !== undefined) {
      vi.stubGlobal('window', {
        matchMedia: vi.fn(() => ({ matches: opts.reducedMotion })),
      });
    }

    const container = new MockElement('div');
    const showcaseFrames = createMultiAsnShowcasePackets();
    const showcaseDissected = buildDissectedFromFrames(
      'pcapng',
      showcaseFrames,
      'showcase',
    );
    const app = createApp(container as unknown as HTMLElement, {
      doc,
      client: {
        parseCapture: vi.fn(async () => showcaseDissected.index),
        dissectCapture: vi.fn(async () => showcaseDissected),
      },
      aiClient: new LocalAiClient({
        workerFactory: () =>
          ({
            onmessage: null,
            onerror: null,
            postMessage: vi.fn(),
            terminate: vi.fn(),
          }) as unknown as LocalAiWorkerLike,
      }),
    });

    return { doc, app, root: app.root as unknown as MockElement, startViewTransitionSpy, showcaseFrames };
  }

  it('wires cockpit telemetry pills and native [popover] / popovertarget triggers', async () => {
    const { app, root, showcaseFrames } = mountShowcaseApp();

    const header = root.findAll((el) => el.classList.contains('cockpit-header'))[0];
    expect(header).toBeDefined();

    // Popover triggers match [popover] hosts
    const asnBtn = root.findAll((el) => el.classList.contains('cockpit-asn-btn'))[0]!;
    const aiBtn = root.findAll((el) => el.classList.contains('cockpit-ai-btn'))[0]!;
    const asnHost = root.findAll((el) => el.classList.contains('workspace-asn-host'))[0]!;
    const aiHost = root.findAll((el) => el.classList.contains('workspace-ai-host'))[0]!;

    expect(asnHost.getAttribute('popover')).toBe('');
    expect(aiHost.getAttribute('popover')).toBe('');
    expect(asnBtn.getAttribute('popovertarget')).toBe(asnHost.id);
    expect(aiBtn.getAttribute('popovertarget')).toBe(aiHost.id);

    // Initial telemetry before capture load
    const pills = root.findAll((el) => el.classList.contains('telemetry-pills'))[0]!;
    expect(pills.textContent).toContain('No capture');
    expect(pills.textContent).toContain('0');

    // Load sample capture -> telemetry updates with filename, packet count, and PQC posture
    const showcaseBtn = root.findAll(
      (el) => el.getAttribute('data-sample-id') === 'multi-asn-pqc-showcase',
    )[0]!;
    showcaseBtn.click();
    await flushMicrotasks();

    expect(pills.textContent).toContain('multi-asn-pqc-showcase.pcapng');
    expect(pills.textContent).toContain(String(showcaseFrames.length));
    expect(pills.textContent).toContain('PQC');
    expect(pills.textContent).toContain('HNDL');

    // Filtering updates packet count pill to filtered/total
    app.applyFilter('proto == dns');
    const filteredCount = app.getFilteredPackets().length;
    expect(pills.textContent).toContain(`${filteredCount}/${showcaseFrames.length}`);

    app.dispose();
  });

  it('wires keyboard shortcuts (/, j/k, ArrowDown/Up, 1/2, e/c, ?), ignores input focus, and cleans up on dispose', async () => {
    const { doc, app, root } = mountShowcaseApp();

    const showcaseBtn = root.findAll(
      (el) => el.getAttribute('data-sample-id') === 'multi-asn-pqc-showcase',
    )[0]!;
    showcaseBtn.click();
    await flushMicrotasks();

    // Ensure focus starts outside inputs
    (doc as unknown as { activeElement: MockElement | null }).activeElement = null;

    // j / ArrowDown / k / ArrowUp step packets
    doc.dispatchEvent({ type: 'keydown', key: 'j' });
    await flushMicrotasks();
    const treeRoot = root.findAll((el) => el.classList.contains('inspector-dissection-tree'))[0]!;
    expect(treeRoot.textContent).toContain('Frame 1');

    doc.dispatchEvent({ type: 'keydown', key: 'ArrowDown' });
    await flushMicrotasks();
    expect(treeRoot.textContent).toContain('Frame 2');

    doc.dispatchEvent({ type: 'keydown', key: 'k' });
    await flushMicrotasks();
    expect(treeRoot.textContent).toContain('Frame 1');

    // e / c expand & collapse DissectionTree
    doc.dispatchEvent({ type: 'keydown', key: 'c' });
    const collapsedBtns = treeRoot.findAll(
      (el) => el.getAttribute('aria-expanded') === 'false',
    );
    expect(collapsedBtns.length).toBeGreaterThan(0);

    doc.dispatchEvent({ type: 'keydown', key: 'e' });
    const expandedBtns = treeRoot.findAll(
      (el) => el.getAttribute('aria-expanded') === 'true',
    );
    expect(expandedBtns.length).toBeGreaterThan(0);

    // 1 / 2 switch 3D Constellation vs Time-Strata Waterfall
    expect(app.viz3dViewport.getMode()).toBe('constellation');
    doc.dispatchEvent({ type: 'keydown', key: '2' });
    expect(app.viz3dViewport.getMode()).toBe('waterfall');
    doc.dispatchEvent({ type: 'keydown', key: '1' });
    expect(app.viz3dViewport.getMode()).toBe('constellation');

    // ? toggles native <dialog> shortcuts modal without redundant role/aria-modal
    const dialog = root.findAll((el) => el.tagName === 'DIALOG')[0]!;
    expect(dialog.getAttribute('role')).toBeNull();
    expect(dialog.getAttribute('aria-modal')).toBeNull();
    expect(dialog.open).toBe(false);

    doc.dispatchEvent({ type: 'keydown', key: '?' });
    expect(dialog.open).toBe(true);

    // Backdrop click light-dismisses the dialog
    dialog.click();
    expect(dialog.open).toBe(false);

    // Header ? button opens and Esc dismisses
    const shortcutsBtn = root.findAll((el) => el.classList.contains('cockpit-shortcuts-btn'))[0]!;
    shortcutsBtn.click();
    expect(dialog.open).toBe(true);
    doc.dispatchEvent({ type: 'keydown', key: 'Escape' });
    expect(dialog.open).toBe(false);

    // '/' focuses FilterBar input, and shortcuts are ignored while focus is inside <input>/<textarea>/<select>
    const filterInput = root.findAll((el) => el.classList.contains('filter-input'))[0]!;
    doc.dispatchEvent({ type: 'keydown', key: '/' });
    expect(doc.activeElement).toBe(filterInput);

    doc.dispatchEvent({ type: 'keydown', key: '2', target: filterInput });
    expect(app.viz3dViewport.getMode()).toBe('constellation');
    doc.dispatchEvent({ type: 'keydown', key: '?', target: filterInput });
    expect(dialog.open).toBe(false);

    const textareaEl = doc.createElement('textarea') as unknown as MockElement;
    textareaEl.focus();
    doc.dispatchEvent({ type: 'keydown', key: '2', target: textareaEl });
    expect(app.viz3dViewport.getMode()).toBe('constellation');

    const selectEl = doc.createElement('select') as unknown as MockElement;
    selectEl.focus();
    doc.dispatchEvent({ type: 'keydown', key: '?', target: selectEl });
    expect(dialog.open).toBe(false);

    // Cleanup on dispose removes doc keydown listener
    (doc as unknown as { activeElement: MockElement | null }).activeElement = null;
    app.dispose();
    doc.dispatchEvent({ type: 'keydown', key: '?' });
    expect(dialog.open).toBe(false);
  });

  it('uses startViewTransition with focus routing when supported and falls back safely under reduced-motion or missing API', async () => {
    try {
      // Case 1: startViewTransition supported & reducedMotion = false
      const supported = mountShowcaseApp({
        withStartViewTransition: true,
        reducedMotion: false,
      });
      const intakeHost = supported.root.findAll(
        (el) => el.classList.contains('workspace-intake-host'),
      )[0]!;
      expect(supported.root.dataset.view).toBe('intake');
      expect(intakeHost.hidden).toBe(false);

      // Loading sample transitions Intake -> Active Capture Workspace via startViewTransition
      const showcaseBtn = supported.root.findAll(
        (el) => el.getAttribute('data-sample-id') === 'multi-asn-pqc-showcase',
      )[0]!;
      showcaseBtn.click();
      await flushMicrotasks();

      expect(supported.startViewTransitionSpy).toHaveBeenCalledTimes(1);
      expect(supported.root.dataset.view).toBe('workspace');
      expect(intakeHost.hidden).toBe(true);
      expect(supported.doc.activeElement?.classList.contains('filter-input')).toBe(true);

      // Intake toggle button transitions back to Intake and routes focus to .drop-zone
      const intakeBtn = supported.root.findAll(
        (el) => el.classList.contains('cockpit-intake-btn'),
      )[0]!;
      intakeBtn.click();
      expect(supported.startViewTransitionSpy).toHaveBeenCalledTimes(2);
      expect(supported.root.dataset.view).toBe('intake');
      expect(intakeHost.hidden).toBe(false);
      expect(supported.doc.activeElement?.classList.contains('drop-zone')).toBe(true);

      // 3D mode switch also uses startViewTransition
      supported.app.viz3dViewport.setMode('waterfall');
      expect(supported.startViewTransitionSpy).toHaveBeenCalledTimes(3);
      expect(supported.app.viz3dViewport.getMode()).toBe('waterfall');
      supported.app.dispose();

      // Case 2: prefers-reduced-motion: reduce bypasses startViewTransition
      const reduced = mountShowcaseApp({
        withStartViewTransition: true,
        reducedMotion: true,
      });
      const reducedIntakeBtn = reduced.root.findAll(
        (el) => el.classList.contains('cockpit-intake-btn'),
      )[0]!;
      reducedIntakeBtn.click();
      expect(reduced.startViewTransitionSpy).not.toHaveBeenCalled();
      expect(reduced.root.dataset.view).toBe('workspace');
      reduced.app.viz3dViewport.setMode('waterfall');
      expect(reduced.startViewTransitionSpy).not.toHaveBeenCalled();
      expect(reduced.app.viz3dViewport.getMode()).toBe('waterfall');
      reduced.app.dispose();

      // Case 3: Missing startViewTransition API falls back synchronously
      vi.unstubAllGlobals();
      const fallback = mountShowcaseApp({ withStartViewTransition: false });
      const fbIntakeBtn = fallback.root.findAll(
        (el) => el.classList.contains('cockpit-intake-btn'),
      )[0]!;
      fbIntakeBtn.click();
      expect(fallback.root.dataset.view).toBe('workspace');
      fallback.app.viz3dViewport.setMode('waterfall');
      expect(fallback.app.viz3dViewport.getMode()).toBe('waterfall');
      fallback.app.dispose();
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('decimates toVizPacketInputs above MAX_VIZ3D_PACKETS while preserving first/last and full table/filter fidelity', () => {
    expect(MAX_VIZ3D_PACKETS).toBe(10_000);
    const resolver = new AsnResolver();
    const total = 12_500;
    const records = Array.from({ length: total }, (_, index) => ({
      row: {
        index,
        frameNumber: index + 1,
        timestampSec: 1700000000 + index * 0.001,
        srcIp: '10.0.0.1',
        dstIp: '10.0.0.2',
        protocol: index % 2 === 0 ? 'TCP' : 'DNS',
        length: 64,
        info: `pkt ${index}`,
      },
      filterRecord: {
        session: `s-${index}`,
        proto: index % 2 === 0 ? 'tcp' : 'dns',
      },
      sessionId: `s-${index}`,
      dissection: [],
      bytes: new Uint8Array(0),
    }));

    const decimated = toVizPacketInputs(records, resolver);
    expect(decimated).toHaveLength(MAX_VIZ3D_PACKETS);
    expect(decimated[0]!.index).toBe(0);
    expect(decimated[decimated.length - 1]!.index).toBe(total - 1);

    const exact = toVizPacketInputs(records.slice(0, 50), resolver);
    expect(exact).toHaveLength(50);
    expect(exact.map((r) => r.index)).toEqual(records.slice(0, 50).map((r) => r.row.index));

    const container = new MockElement('div');
    const app = createApp(container as unknown as HTMLElement, {
      doc: createMockDoc(),
      initialDataset: { packets: records, streams: [] },
    });
    expect(app.getFilteredPackets()).toHaveLength(total);
    app.applyFilter('proto == dns');
    expect(app.getFilteredPackets()).toHaveLength(total / 2);
    app.dispose();
  });

  it('materializes lazy DissectionNode[] only when selectPacket() is called', () => {
    const getterSpy = vi.fn(() => [
      {
        id: 'frame-0',
        label: 'Frame 1',
        value: '64 bytes',
        layer: 'frame',
        offset: 0,
        length: 64,
      },
    ]);
    const pkt: WorkspaceDataset['packets'][number] = {
      row: {
        index: 0,
        frameNumber: 1,
        timestampSec: 1700000000,
        srcIp: '10.0.0.1',
        dstIp: '10.0.0.2',
        protocol: 'TCP',
        length: 64,
        info: 'SYN',
      },
      filterRecord: { session: '1', proto: 'tcp' },
      sessionId: '1',
      get dissection() {
        return getterSpy();
      },
      bytes: new Uint8Array(64),
    };

    const container = new MockElement('div');
    const app = createApp(container as unknown as HTMLElement, {
      doc: createMockDoc(),
      initialDataset: { packets: [pkt], streams: [] },
    });

    app.applyFilter('proto == tcp');
    expect(getterSpy).not.toHaveBeenCalled();

    app.selectPacket(0);
    expect(getterSpy).toHaveBeenCalledTimes(1);

    app.dispose();
  });
});
