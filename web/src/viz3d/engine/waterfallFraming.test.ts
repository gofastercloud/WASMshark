import { afterEach, describe, expect, it, vi } from 'vitest';
import * as THREE from 'three';
import { createBuiltinAsnTrie } from '../../asn/index.ts';
import { IP_PROTO_TCP, IP_PROTO_UDP } from '../../samples/frames.ts';
import {
  SHOWCASE_PACKET_COUNT,
  createMultiAsnShowcasePackets,
} from '../../samples/multiAsnShowcase.ts';
import { buildConstellationLayout, buildWaterfallLayout } from '../model/layout.ts';
import type { VizPacketInput } from '../model/types.ts';
import { WaterfallLayer } from '../waterfall/waterfallLayer.ts';
import { computeCameraPresetPose } from './cameraPresets.ts';

function showcasePacketsToVizInputs(): VizPacketInput[] {
  const trie = createBuiltinAsnTrie();
  const samplePackets = createMultiAsnShowcasePackets();

  return samplePackets.map((pkt, index) => {
    const frame = pkt.frame;
    const ipOff = 14;
    const ihl = (frame[ipOff]! & 0x0f) * 4;
    const ipProto = frame[ipOff + 9]!;
    const srcIp = `${frame[ipOff + 12]}.${frame[ipOff + 13]}.${frame[ipOff + 14]}.${frame[ipOff + 15]}`;
    const dstIp = `${frame[ipOff + 16]}.${frame[ipOff + 17]}.${frame[ipOff + 18]}.${frame[ipOff + 19]}`;
    const seg = frame.subarray(ipOff + ihl);
    const sView = new DataView(seg.buffer, seg.byteOffset, seg.byteLength);
    const srcPort = sView.getUint16(0, false);
    const dstPort = sView.getUint16(2, false);

    let protocol = 'tcp';
    let tlsPosture: VizPacketInput['tlsPosture'];
    let tlsPqc = false;
    let pqcOffered = false;
    let tcpFlagsRst = false;
    let dnsRcode: string | undefined;

    if (ipProto === IP_PROTO_UDP) {
      if (srcPort === 53 || dstPort === 53) {
        protocol = 'dns';
        if (srcPort === 53) dnsRcode = 'NXDOMAIN';
      } else {
        protocol = 'quic';
        pqcOffered = true;
      }
    } else if (ipProto === IP_PROTO_TCP) {
      const tcpFlags = seg[13]!;
      tcpFlagsRst = (tcpFlags & 0x04) !== 0;
      if ((srcPort === 443 || dstPort === 443) && seg.length > 20) {
        protocol = 'tls';
        if (dstIp === '104.16.132.229' || srcIp === '104.16.132.229') {
          tlsPosture = 'hybrid';
          tlsPqc = true;
        } else if (dstIp === '23.45.67.89' || srcIp === '23.45.67.89') {
          tlsPosture = 'weak';
        } else {
          tlsPosture = 'classical';
          pqcOffered = true;
        }
      }
    }

    const srcAsn = trie.lookup(srcIp);
    const dstAsn = trie.lookup(dstIp);

    return {
      index,
      timestampSec: pkt.tsSec + pkt.tsUsec / 1_000_000,
      length: pkt.origLen ?? frame.length,
      srcIp,
      dstIp,
      protocol,
      srcPort,
      dstPort,
      sessionId: `${srcIp}:${srcPort}->${dstIp}:${dstPort}:${protocol}`,
      tlsPosture,
      tlsPqc,
      pqcOffered,
      tcpFlagsRst,
      dnsRcode,
      asnSrc: srcAsn?.asn ?? undefined,
      asnOrgSrc: srcAsn?.org,
      asnDst: dstAsn?.asn ?? undefined,
      asnOrgDst: dstAsn?.org,
    };
  });
}

function assertPointsContainedInFrustum(
  points: readonly { x: number; y: number; z: number }[],
  pose: { position: { x: number; y: number; z: number }; target: { x: number; y: number; z: number } },
  aspect: number,
  fovDeg = 50,
): void {
  const camera = new THREE.PerspectiveCamera(fovDeg, aspect, 0.1, 2000);
  camera.position.set(pose.position.x, pose.position.y, pose.position.z);
  camera.lookAt(pose.target.x, pose.target.y, pose.target.z);
  camera.updateMatrixWorld(true);

  const projected = new THREE.Vector3();
  for (const pt of points) {
    projected.set(pt.x, pt.y, pt.z).project(camera);
    expect(projected.x).toBeGreaterThanOrEqual(-0.95);
    expect(projected.x).toBeLessThanOrEqual(0.95);
    expect(projected.y).toBeGreaterThanOrEqual(-0.95);
    expect(projected.y).toBeLessThanOrEqual(0.95);
    expect(projected.z).toBeGreaterThanOrEqual(-1);
    expect(projected.z).toBeLessThanOrEqual(1);
  }
}

describe('aspect-aware waterfall camera framing', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('frames all 36 Multi-ASN showcase points inside the viewport on desktop (16:9) and narrow mobile (9:16 / 390x844)', () => {
    const packets = showcasePacketsToVizInputs();
    expect(packets).toHaveLength(SHOWCASE_PACKET_COUNT);

    const scene = buildWaterfallLayout(packets);
    const layer = new WaterfallLayer();
    layer.setScene(scene);

    const worldPoints = layer.getWorldPoints();
    const worldBounds = layer.getWorldBounds();
    expect(worldPoints).toHaveLength(36);

    const desktopAspect = 16 / 9;
    const mobileAspect = 390 / 844;

    const desktopOverview = computeCameraPresetPose('overview', {
      waterfallPoints: worldPoints,
      waterfallBounds: worldBounds,
      aspect: desktopAspect,
      fovDeg: 50,
    });
    assertPointsContainedInFrustum(worldPoints, desktopOverview, desktopAspect, 50);

    const mobileOverview = computeCameraPresetPose('overview', {
      waterfallPoints: worldPoints,
      waterfallBounds: worldBounds,
      aspect: mobileAspect,
      fovDeg: 50,
    });
    assertPointsContainedInFrustum(worldPoints, mobileOverview, mobileAspect, 50);

    // Narrow mobile aspect must pull the camera further back than desktop 16:9
    const distDesktop = Math.hypot(
      desktopOverview.position.x - desktopOverview.target.x,
      desktopOverview.position.y - desktopOverview.target.y,
      desktopOverview.position.z - desktopOverview.target.z,
    );
    const distMobile = Math.hypot(
      mobileOverview.position.x - mobileOverview.target.x,
      mobileOverview.position.y - mobileOverview.target.y,
      mobileOverview.position.z - mobileOverview.target.z,
    );
    expect(distMobile).toBeGreaterThan(distDesktop);

    // Also verify pqc_audit, anomaly_focus, and selected_flow containment
    const pqcPoints = worldPoints.filter((p) => p.posture === 'PQC_PROTECTED');
    expect(pqcPoints.length).toBeGreaterThan(0);
    for (const aspect of [desktopAspect, mobileAspect]) {
      const pqcPose = computeCameraPresetPose('pqc_audit', {
        waterfallPoints: worldPoints,
        waterfallBounds: worldBounds,
        aspect,
        fovDeg: 50,
      });
      assertPointsContainedInFrustum(pqcPoints, pqcPose, aspect, 50);

      const anomalyPoints = worldPoints.filter(
        (p) => p.hasAnomaly || p.posture === 'WEAK_OR_DEPRECATED',
      );
      expect(anomalyPoints.length).toBeGreaterThan(0);
      const anomalyPose = computeCameraPresetPose('anomaly_focus', {
        waterfallPoints: worldPoints,
        waterfallBounds: worldBounds,
        aspect,
        fovDeg: 50,
      });
      assertPointsContainedInFrustum(anomalyPoints, anomalyPose, aspect, 50);

      const selectedPose = computeCameraPresetPose('selected_flow', {
        waterfallPoints: worldPoints,
        waterfallBounds: worldBounds,
        selectedCenter: worldPoints[0],
        selectedRadius: 6,
        aspect,
        fovDeg: 50,
      });
      assertPointsContainedInFrustum([worldPoints[0]!], selectedPose, aspect, 50);
    }

    layer.dispose();
  });

  it('keeps Constellation mode camera framing unchanged when waterfall context is absent', () => {
    const packets = showcasePacketsToVizInputs();
    const graph = buildConstellationLayout(packets);
    const poseA = computeCameraPresetPose('overview', { graph });
    const poseB = computeCameraPresetPose('overview', {
      graph,
      aspect: 390 / 844,
      fovDeg: 50,
    });
    expect(poseA).toEqual(poseB);
  });
});
