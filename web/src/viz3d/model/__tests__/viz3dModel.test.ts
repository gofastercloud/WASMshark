import { describe, expect, it } from 'vitest';
import { AsnResolver } from '../../../asn/index.ts';
import { parseFilter } from '../../../filter/index.ts';
import {
  classifyPacketPosture,
  getPostureColor,
  getProtocolColor,
  resolveEntityColor,
} from '../colors.ts';
import {
  computeSceneFilterMask,
  computeWaterfallFilterMask,
  evaluateAndComputeSceneMask,
  selectionToFilterExpr,
} from '../filterSync.ts';
import {
  buildConstellationLayout,
  buildHoverTargetInfo,
  buildWaterfallLayout,
} from '../layout.ts';
import type { VizPacketInput } from '../types.ts';

function makeSamplePackets(): VizPacketInput[] {
  return [
    {
      index: 0,
      timestampSec: 100.0,
      length: 512,
      srcIp: '192.168.1.10',
      dstIp: '1.1.1.1',
      protocol: 'tls',
      srcPort: 54321,
      dstPort: 443,
      sessionId: 'sess-pqc',
      tlsPosture: 'hybrid',
      tlsPqc: true,
      tlsJa4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
      tlsSni: 'cloudflare.com',
      asnDst: 'AS13335',
      asnOrgDst: 'Cloudflare',
      ipSrc: '192.168.1.10',
      ipDst: '1.1.1.1',
      proto: 'tls',
      port: 443,
    },
    {
      index: 1,
      timestampSec: 105.0,
      length: 256,
      srcIp: '192.168.1.10',
      dstIp: '8.8.8.8',
      protocol: 'dns',
      srcPort: 55100,
      dstPort: 53,
      dnsQname: 'example.com',
      dnsRcode: 'NXDOMAIN',
      ipSrc: '192.168.1.10',
      ipDst: '8.8.8.8',
      proto: 'dns',
      port: 53,
    },
    {
      index: 2,
      timestampSec: 110.0,
      length: 1024,
      srcIp: '192.168.1.20',
      dstIp: '1.1.1.1',
      protocol: 'tls',
      srcPort: 54322,
      dstPort: 443,
      sessionId: 'sess-classical',
      tlsPosture: 'classical',
      pqcOffered: true,
      ipSrc: '192.168.1.20',
      ipDst: '1.1.1.1',
      proto: 'tls',
      port: 443,
    },
    {
      index: 3,
      timestampSec: 110.0,
      length: 64,
      srcIp: '192.168.1.20',
      dstIp: '1.1.1.1',
      protocol: 'tcp',
      srcPort: 54322,
      dstPort: 443,
      tcpFlagsRst: true,
      ipSrc: '192.168.1.20',
      ipDst: '1.1.1.1',
      proto: 'tcp',
      port: 443,
    },
  ];
}

describe('viz3d empty and fallback behaviour', () => {
  it('returns valid empty structures for empty captures without throwing', () => {
    const graph = buildConstellationLayout([]);
    expect(graph.mode).toBe('constellation');
    expect(graph.rings).toEqual([]);
    expect(graph.nodes).toEqual([]);
    expect(graph.conduits).toEqual([]);
    expect(graph.totalPackets).toBe(0);
    expect(graph.totalBytes).toBe(0);

    const waterfall = buildWaterfallLayout([]);
    expect(waterfall.mode).toBe('waterfall');
    expect(waterfall.points).toEqual([]);
    expect(waterfall.strataLabels).toEqual([]);
    expect(waterfall.laneIds).toEqual([]);

    const mask = computeSceneFilterMask(graph, []);
    expect(mask.hasActiveFilter).toBe(false);
    expect(mask.highlightedNodeIds.size).toBe(0);
  });

  it('handles unknown ASN and PQC metadata gracefully', () => {
    const packets: VizPacketInput[] = [
      {
        index: 0,
        timestampSec: 42,
        length: 120,
        srcIp: '203.0.113.5',
        dstIp: '198.51.100.9',
        protocol: 'customproto',
      },
    ];
    const graph = buildConstellationLayout(packets);
    expect(graph.rings).toHaveLength(2);
    expect(graph.nodes).toHaveLength(2);
    expect(graph.conduits).toHaveLength(1);
    expect(graph.nodes[0]!.posture).toBe('PQC_OFFERED_CLASSICAL_SELECTED');

    const waterfall = buildWaterfallLayout(packets);
    expect(waterfall.points).toHaveLength(1);
    expect(waterfall.points[0]!.position.x).toBe(0);
  });
});

describe('constellation orbital ring grouping and Bezier conduits', () => {
  it('groups hosts by ASN/subnet deterministically and computes Bezier control points', () => {
    const resolver = new AsnResolver();
    const packets = makeSamplePackets();
    const g1 = buildConstellationLayout(packets, { asnResolver: resolver });
    const g2 = buildConstellationLayout(packets, { asnResolver: resolver });

    expect(g1).toEqual(g2);
    expect(g1.totalPackets).toBe(4);
    expect(g1.nodes.map((n) => n.ip).sort()).toEqual([
      '1.1.1.1',
      '192.168.1.10',
      '192.168.1.20',
      '8.8.8.8',
    ]);

    const cfRing = g1.rings.find((r) => r.asn === 'AS13335');
    expect(cfRing).toBeDefined();
    expect(cfRing!.hostIds).toContain('1.1.1.1');
    expect(cfRing!.posture).toBe('WEAK_OR_DEPRECATED');
    expect(cfRing!.hasAnomaly).toBe(true);

    // Parallel conduits between 192.168.1.20 and 1.1.1.1 should have distinct control points
    const parallel = g1.conduits.filter(
      (c) => c.srcIp === '192.168.1.20' && c.dstIp === '1.1.1.1',
    );
    expect(parallel).toHaveLength(2);
    expect(parallel[0]!.controlPoints).toHaveLength(4);
    expect(parallel[0]!.controlPoints[1]).not.toEqual(parallel[1]!.controlPoints[1]);

    const hover = buildHoverTargetInfo({ kind: 'host', node: g1.nodes[0]! });
    expect(hover.kind).toBe('host');
    expect(hover.pqcBadge).toBeDefined();
  });
});

describe('waterfall coordinate projection', () => {
  it('projects packets onto normalized time X, protocol/port stratum Y, and flow/ASN lane Z', () => {
    const packets = makeSamplePackets();
    const scene = buildWaterfallLayout(packets);

    expect(scene.points).toHaveLength(4);
    expect(scene.minTimestampSec).toBe(100);
    expect(scene.maxTimestampSec).toBe(110);

    const [p0, p1, p2, p3] = scene.points;
    expect(p0!.position.x).toBe(0);
    expect(p1!.position.x).toBeCloseTo(0.5, 6);
    expect(p2!.position.x).toBe(1);
    expect(p3!.position.x).toBe(1);

    // TLS stratum sits above TCP stratum, which sits above DNS stratum
    expect(p0!.position.y).toBeGreaterThan(p3!.position.y);
    expect(p3!.position.y).toBeGreaterThan(p1!.position.y);

    // Distinct flows receive distinct deterministic Z lanes
    const zSet = new Set(scene.points.map((pt) => pt.position.z));
    expect(zSet.size).toBeGreaterThanOrEqual(3);
  });
});

describe('PQC and protocol colour mapping', () => {
  it('maps PQC, classical ECDHE, and weak/anomaly postures to distinct colours and pulse states', () => {
    const pqcColor = getPostureColor('PQC_PROTECTED');
    expect(pqcColor.hex).toBe('#00e5ff');
    expect(pqcColor.emissiveHex).toBe('#00ffa3');
    expect(pqcColor.pulseSpeed).toBe(0);

    const classicalColor = getPostureColor('PQC_OFFERED_CLASSICAL_SELECTED');
    expect(classicalColor.hex).toBe('#f59e0b');
    expect(classicalColor.pulseSpeed).toBe(0);

    const weakColor = getPostureColor('WEAK_OR_DEPRECATED');
    expect(weakColor.hex).toBe('#ef4444');
    expect(weakColor.pulseSpeed).toBeGreaterThan(0);

    const httpCleartext = classifyPacketPosture({
      index: 10,
      timestampSec: 1,
      length: 80,
      srcIp: '10.0.0.1',
      dstIp: '10.0.0.2',
      protocol: 'http',
    });
    expect(httpCleartext.posture).toBe('WEAK_OR_DEPRECATED');

    const protoSpec = getProtocolColor('quic');
    expect(protoSpec.label).toBe('QUIC');
    const resolvedProtoAnomaly = resolveEntityColor(
      'protocol',
      'PQC_PROTECTED',
      'tcp',
      true,
    );
    expect(resolvedProtoAnomaly.pulseSpeed).toBeGreaterThan(0);
  });
});

describe('bi-directional filter synchronisation', () => {
  it('converts 3D selections into valid display-filter expressions', () => {
    const exprs = [
      selectionToFilterExpr({ kind: 'host', ip: '1.1.1.1' }),
      selectionToFilterExpr({ kind: 'ring', ringId: 'AS13335', asn: '13335' }),
      selectionToFilterExpr({ kind: 'ring', ringId: 'RFC1918:192.168.1.0/24', cidr: '192.168.1.0/24' }),
      selectionToFilterExpr({
        kind: 'conduit',
        conduitId: 'c1',
        srcIp: '192.168.1.10',
        dstIp: '1.1.1.1',
        protocol: 'tls',
        dstPort: 443,
      }),
      selectionToFilterExpr({
        kind: 'conduit',
        conduitId: 'c2',
        srcIp: '192.168.1.10',
        dstIp: '1.1.1.1',
        sessionId: 'sess-pqc',
      }),
      selectionToFilterExpr({
        kind: 'point',
        packetIndex: 1,
        srcIp: '192.168.1.10',
        dstIp: '8.8.8.8',
        protocol: 'dns',
      }),
    ];

    expect(exprs[0]).toBe('ip == 1.1.1.1');
    expect(exprs[1]).toBe('asn == AS13335');
    expect(exprs[2]).toBe('net == 192.168.1.0/24');
    expect(exprs[3]).toBe('ip.src == 192.168.1.10 && ip.dst == 1.1.1.1 && proto == tls && port == 443');
    expect(exprs[4]).toBe('session == "sess-pqc"');

    for (const expr of exprs) {
      const parsed = parseFilter(expr);
      expect(parsed.diagnostics).toEqual([]);
      expect(parsed.ast).not.toBeNull();
    }
  });

  it('computes highlight and dim masks from active display filters and waterfall points', () => {
    const packets = makeSamplePackets();
    const graph = buildConstellationLayout(packets);
    const waterfall = buildWaterfallLayout(packets);

    const evalResult = evaluateAndComputeSceneMask(graph, packets, 'tls.pqc == true');
    expect(evalResult.ok).toBe(true);
    expect(Array.from(evalResult.matchedPacketIndices)).toEqual([0]);
    expect(evalResult.mask.hasActiveFilter).toBe(true);
    expect(evalResult.mask.highlightedNodeIds.has('192.168.1.10')).toBe(true);
    expect(evalResult.mask.highlightedNodeIds.has('1.1.1.1')).toBe(true);
    expect(evalResult.mask.dimmedNodeIds.has('8.8.8.8')).toBe(true);
    expect(evalResult.mask.nodeOpacity.get('8.8.8.8')).toBeLessThan(0.5);
    expect(evalResult.mask.nodeOpacity.get('1.1.1.1')).toBe(1.0);

    const wfMask = computeWaterfallFilterMask(waterfall, evalResult.matchedPacketIndices);
    expect(wfMask.hasActiveFilter).toBe(true);
    expect(wfMask.highlightedPacketIndices.has(0)).toBe(true);
    expect(wfMask.dimmedPacketIndices.has(1)).toBe(true);

    // Invalid filter falls back to un-dimmed scene with diagnostics
    const invalid = evaluateAndComputeSceneMask(graph, packets, 'unknown.field == 1');
    expect(invalid.ok).toBe(false);
    expect(invalid.diagnostics.length).toBeGreaterThan(0);
    expect(invalid.mask.hasActiveFilter).toBe(false);
    expect(invalid.mask.dimmedNodeIds.size).toBe(0);
  });
});
