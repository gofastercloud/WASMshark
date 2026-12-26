import { afterEach, describe, expect, it, vi } from 'vitest';
import * as THREE from 'three';
import { buildWaterfallLayout } from '../model/layout.ts';
import type { VizPacketInput } from '../model/types.ts';
import { WaterfallLayer } from './waterfallLayer.ts';

function makeWaterfallSamplePackets(): VizPacketInput[] {
  return [
    {
      index: 0,
      timestampSec: 100.0,
      length: 128,
      srcIp: '10.24.8.15',
      dstIp: '9.9.9.9',
      protocol: 'dns',
      srcPort: 53410,
      dstPort: 53,
      sessionId: 'flow-dns',
      dnsRcode: 'NXDOMAIN',
      asnSrc: 'AS64512',
      asnDst: 'AS19281',
    },
    {
      index: 1,
      timestampSec: 100.2,
      length: 74,
      srcIp: '10.24.8.15',
      dstIp: '104.16.132.229',
      protocol: 'tcp',
      srcPort: 54000,
      dstPort: 443,
      sessionId: 'flow-pqc',
      asnSrc: 'AS64512',
      asnDst: 'AS13335',
    },
    {
      index: 2,
      timestampSec: 100.21,
      length: 1420,
      srcIp: '10.24.8.15',
      dstIp: '104.16.132.229',
      protocol: 'tls',
      srcPort: 54000,
      dstPort: 443,
      sessionId: 'flow-pqc',
      tlsPosture: 'hybrid',
      tlsPqc: true,
      tlsJa4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
      asnSrc: 'AS64512',
      asnDst: 'AS13335',
    },
    {
      index: 3,
      timestampSec: 101.0,
      length: 1200,
      srcIp: '10.24.8.42',
      dstIp: '142.250.190.78',
      protocol: 'quic',
      srcPort: 55123,
      dstPort: 443,
      sessionId: 'flow-quic',
      tlsPosture: 'classical',
      pqcOffered: true,
      asnSrc: 'AS64512',
      asnDst: 'AS15169',
    },
    {
      index: 4,
      timestampSec: 102.0,
      length: 512,
      srcIp: '10.24.8.15',
      dstIp: '23.45.67.89',
      protocol: 'http',
      srcPort: 56001,
      dstPort: 80,
      sessionId: 'flow-http',
      tcpFlagsRst: true,
      asnSrc: 'AS64512',
      asnDst: 'AS20940',
    },
  ];
}

describe('WaterfallLayer normalization, playhead, labels, and disposal', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('normalizes large raw stratum/lane spacing into compact world-space bounds and floor grid', () => {
    const packets = makeWaterfallSamplePackets();
    // Deliberately inflate raw stratumSpacing and laneSpacing
    const scene = buildWaterfallLayout(packets, {
      stratumSpacing: 50,
      laneSpacing: 30,
    });
    const layer = new WaterfallLayer();
    layer.setScene(scene);

    const bounds = layer.getWorldBounds();
    const points = layer.getWorldPoints();

    expect(points).toHaveLength(packets.length);
    expect(bounds.size.x).toBeLessThanOrEqual(26.0001);
    expect(bounds.size.y).toBeLessThanOrEqual(10.0001);
    expect(bounds.size.z).toBeLessThanOrEqual(18.0001);
    expect(bounds.min.y).toBeGreaterThanOrEqual(0);
    expect(bounds.center.z).toBeCloseTo(0, 5);
    expect(bounds.center.x).toBeCloseTo((bounds.min.x + bounds.max.x) / 2, 5);
    expect(bounds.center.y).toBeCloseTo((bounds.min.y + bounds.max.y) / 2, 5);

    const floorGrid = layer.root.getObjectByName('waterfall-floor-grid') as THREE.LineSegments;
    expect(floorGrid).toBeDefined();
    floorGrid.geometry.computeBoundingBox();
    const gridBox = floorGrid.geometry.boundingBox!;
    expect(gridBox.max.x - gridBox.min.x).toBeCloseTo(bounds.size.x + 2.4, 4);
    expect(gridBox.max.z - gridBox.min.z).toBeCloseTo(bounds.size.z + 2.4, 4);

    layer.dispose();
  });

  it('sizes playhead slice and cursor line strictly to (Y, Z) data bounds and scrubs along X', () => {
    const packets = makeWaterfallSamplePackets();
    const scene = buildWaterfallLayout(packets);
    const layer = new WaterfallLayer();
    layer.setScene(scene);

    const bounds = layer.getWorldBounds();
    const slice = layer.root.getObjectByName('waterfall-playhead') as THREE.Mesh<
      THREE.PlaneGeometry,
      THREE.MeshBasicMaterial
    >;
    const line = layer.root.getObjectByName('waterfall-playhead-line') as THREE.Line;

    expect(slice).toBeDefined();
    expect(line).toBeDefined();
    expect(slice.material.opacity).toBeLessThanOrEqual(0.1);

    const params = slice.geometry.parameters;
    expect(params.width).toBeCloseTo(Math.max(0.8, bounds.size.z + 0.6), 4);
    expect(params.height).toBeCloseTo(Math.max(0.8, bounds.size.y + 0.6), 4);

    const startX = slice.position.x;
    expect(startX).toBeCloseTo(bounds.min.x, 4);
    expect(line.position.x).toBeCloseTo(startX, 4);

    layer.update(0.016, { playing: false, speed: 1, timeCursor: 0.5 }, true);
    expect(slice.position.x).toBeCloseTo(bounds.center.x, 4);
    expect(line.position.x).toBeCloseTo(bounds.center.x, 4);

    layer.update(0.016, { playing: false, speed: 1, timeCursor: 1.0 }, true);
    expect(slice.position.x).toBeCloseTo(bounds.max.x, 4);
    expect(line.position.x).toBeCloseTo(bounds.max.x, 4);

    layer.dispose();
  });

  it('creates stratum and lane sprite labels with Node DataTexture fallback and disposes all resources deterministically', () => {
    const geoDisposeSpy = vi.spyOn(THREE.BufferGeometry.prototype, 'dispose');
    const matDisposeSpy = vi.spyOn(THREE.Material.prototype, 'dispose');
    const texDisposeSpy = vi.spyOn(THREE.Texture.prototype, 'dispose');

    const packets = makeWaterfallSamplePackets();
    const scene = buildWaterfallLayout(packets);
    const layer = new WaterfallLayer();
    layer.setScene(scene);

    const sprites = layer.root.children.filter(
      (obj): obj is THREE.Sprite => obj instanceof THREE.Sprite,
    );
    const stratumLabels = sprites.filter((s) =>
      s.name.startsWith('waterfall-stratum-label-'),
    );
    const laneLabels = sprites.filter((s) =>
      s.name.startsWith('waterfall-lane-label-'),
    );

    expect(stratumLabels.map((s) => s.name).sort()).toEqual([
      'waterfall-stratum-label-DNS',
      'waterfall-stratum-label-HTTP',
      'waterfall-stratum-label-QUIC',
      'waterfall-stratum-label-TCP',
      'waterfall-stratum-label-TLS',
    ]);
    expect(laneLabels.length).toBeGreaterThan(0);

    for (const sprite of sprites) {
      expect(sprite.material.map).toBeInstanceOf(THREE.DataTexture);
    }

    // Replacing scene disposes all prior geometries, materials, and textures
    const expectedSpriteCount = sprites.length;
    layer.setScene(buildWaterfallLayout(packets.slice(0, 2)));
    expect(texDisposeSpy).toHaveBeenCalledTimes(expectedSpriteCount);
    expect(geoDisposeSpy).toHaveBeenCalled();
    expect(matDisposeSpy).toHaveBeenCalled();

    const prevGeoCount = geoDisposeSpy.mock.calls.length;
    const prevMatCount = matDisposeSpy.mock.calls.length;
    const prevTexCount = texDisposeSpy.mock.calls.length;

    // Disposing layer cleans up remaining resources and is idempotent
    layer.dispose();
    const afterGeoCount = geoDisposeSpy.mock.calls.length;
    const afterMatCount = matDisposeSpy.mock.calls.length;
    const afterTexCount = texDisposeSpy.mock.calls.length;

    expect(afterGeoCount).toBeGreaterThan(prevGeoCount);
    expect(afterMatCount).toBeGreaterThan(prevMatCount);
    expect(afterTexCount).toBeGreaterThan(prevTexCount);

    layer.dispose();
    expect(geoDisposeSpy).toHaveBeenCalledTimes(afterGeoCount);
    expect(matDisposeSpy).toHaveBeenCalledTimes(afterMatCount);
    expect(texDisposeSpy).toHaveBeenCalledTimes(afterTexCount);
  });

  it('handles empty WaterfallScene gracefully', () => {
    const layer = new WaterfallLayer();
    layer.setScene(buildWaterfallLayout([]));
    expect(layer.getWorldPoints()).toEqual([]);
    expect(layer.getWorldBounds()).toEqual({
      min: { x: 0, y: 0, z: 0 },
      max: { x: 0, y: 0, z: 0 },
      center: { x: 0, y: 0, z: 0 },
      size: { x: 0, y: 0, z: 0 },
    });
    expect(() => layer.dispose()).not.toThrow();
  });
});
