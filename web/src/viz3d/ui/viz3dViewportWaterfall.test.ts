import { describe, expect, it } from 'vitest';
import * as THREE from 'three';
import { createMockDoc, type MockElement } from '../../components/mockDom.ts';
import type { CameraPresetContext } from '../engine/cameraPresets.ts';
import type {
  SceneEngineOptions,
  SceneEngineReady,
  SceneEngineResult,
  SceneLayer,
} from '../engine/sceneEngine.ts';
import type { CameraPreset, VizPacketInput } from '../model/types.ts';
import { createViz3dViewport } from './Viz3dViewport.ts';

function makePackets(): VizPacketInput[] {
  return [
    {
      index: 0,
      timestampSec: 1.0,
      length: 512,
      srcIp: '10.0.0.10',
      dstIp: '1.1.1.1',
      protocol: 'tls',
      srcPort: 50001,
      dstPort: 443,
      sessionId: 'sess-pqc',
      tlsPosture: 'hybrid',
      tlsPqc: true,
      asnSrc: 'AS64512',
      asnDst: 'AS13335',
    },
    {
      index: 1,
      timestampSec: 2.0,
      length: 128,
      srcIp: '10.0.0.20',
      dstIp: '8.8.8.8',
      protocol: 'dns',
      srcPort: 50002,
      dstPort: 53,
      dnsRcode: 'NXDOMAIN',
      asnSrc: 'AS64512',
      asnDst: 'AS15169',
    },
  ];
}

function makeExpandedPackets(): VizPacketInput[] {
  return [
    ...makePackets(),
    {
      index: 2,
      timestampSec: 4.5,
      length: 1024,
      srcIp: '10.0.0.30',
      dstIp: '9.9.9.9',
      protocol: 'quic',
      srcPort: 50003,
      dstPort: 443,
      sessionId: 'sess-quic',
      tlsPosture: 'pqc',
      tlsPqc: true,
      asnSrc: 'AS64512',
      asnDst: 'AS19281',
    },
  ];
}

interface FlyToCall {
  readonly preset: CameraPreset;
  readonly context?: CameraPresetContext;
}

function createFakeEngine(reducedMotion = false) {
  let activeLayer: SceneLayer | null = null;
  const scene = new THREE.Scene();
  const flyToCalls: FlyToCall[] = [];

  const factory = (_options: SceneEngineOptions): SceneEngineResult => {
    const ready: SceneEngineReady = {
      status: 'ready',
      renderer: {} as SceneEngineReady['renderer'],
      scene,
      camera: new THREE.PerspectiveCamera(),
      controls: {} as SceneEngineReady['controls'],
      composer: {} as SceneEngineReady['composer'],
      renderPass: {} as SceneEngineReady['renderPass'],
      bloomPass: {} as SceneEngineReady['bloomPass'],
      isReducedMotion: () => reducedMotion,
      setLayer: (layer) => {
        if (activeLayer) activeLayer.unmount(scene);
        activeLayer = layer;
        if (activeLayer) activeLayer.mount(scene);
      },
      getActiveLayer: () => activeLayer,
      setPlaybackState: () => {},
      getPlaybackState: () => ({ playing: true, speed: 1, timeCursor: 0 }),
      applyFilterMask: (mask) => activeLayer?.applyFilterMask?.(mask),
      setColorMode: (cm) => activeLayer?.setColorMode?.(cm),
      flyToPreset: (preset, context) => {
        flyToCalls.push({ preset, context });
      },
      setBloomEnabled: () => {},
      resize: () => {},
      start: () => {},
      stop: () => {},
      renderFrame: () => {},
      pickAtNdc: () => null,
      dispose: () => {
        if (activeLayer) {
          activeLayer.unmount(scene);
          activeLayer.dispose();
          activeLayer = null;
        }
      },
    };
    return ready;
  };

  return { factory, flyToCalls };
}

describe('Viz3dViewport waterfall auto-framing & preset context', () => {
  it('auto-frames overview with waterfall points and bounds on initial mount in waterfall mode', () => {
    const doc = createMockDoc();
    const container = doc.createElement('div');
    const engine = createFakeEngine();

    const viewport = createViz3dViewport(container, {
      doc,
      packets: makePackets(),
      initialMode: 'waterfall',
      sceneEngineFactory: engine.factory,
    });

    expect(engine.flyToCalls).toHaveLength(1);
    const call = engine.flyToCalls[0]!;
    expect(call.preset).toBe('overview');
    expect(call.context?.waterfallPoints).toHaveLength(2);
    expect(call.context?.waterfallBounds).toBeDefined();
    expect(call.context?.waterfallBounds?.size.x).toBeGreaterThan(0);

    viewport.dispose();
  });

  it('auto-frames on switching to waterfall mode and passes waterfall context on preset clicks', () => {
    const doc = createMockDoc();
    const container = doc.createElement('div');
    const engine = createFakeEngine();

    const viewport = createViz3dViewport(container, {
      doc,
      packets: makePackets(),
      sceneEngineFactory: engine.factory,
    });

    // Constellation mount does not auto-frame waterfall, and preset click uses graph context
    expect(engine.flyToCalls).toHaveLength(0);
    const controlsRoot = viewport.controlsBar.root as unknown as MockElement;
    const overviewBtn = controlsRoot.findAll((el) => el.dataset.preset === 'overview')[0]!;
    overviewBtn.click();
    expect(engine.flyToCalls).toHaveLength(1);
    expect(engine.flyToCalls[0]!.context?.graph).toBeDefined();
    expect(engine.flyToCalls[0]!.context?.waterfallPoints).toBeUndefined();

    // Switch to waterfall mode -> auto-frames overview with waterfall bounds/points
    const waterfallBtn = controlsRoot.findAll((el) => el.dataset.mode === 'waterfall')[0]!;
    waterfallBtn.click();
    expect(engine.flyToCalls).toHaveLength(2);
    expect(engine.flyToCalls[1]!.preset).toBe('overview');
    expect(engine.flyToCalls[1]!.context?.waterfallPoints).toHaveLength(2);
    expect(engine.flyToCalls[1]!.context?.waterfallBounds).toBeDefined();

    // Preset clicks in waterfall mode pass active waterfall context
    const pqcBtn = controlsRoot.findAll((el) => el.dataset.preset === 'pqc_audit')[0]!;
    const anomalyBtn = controlsRoot.findAll((el) => el.dataset.preset === 'anomaly_focus')[0]!;
    overviewBtn.click();
    pqcBtn.click();
    anomalyBtn.click();

    expect(engine.flyToCalls).toHaveLength(5);
    for (const [idx, expectedPreset] of [
      [2, 'overview'],
      [3, 'pqc_audit'],
      [4, 'anomaly_focus'],
    ] as const) {
      const call = engine.flyToCalls[idx]!;
      expect(call.preset).toBe(expectedPreset);
      expect(call.context?.waterfallPoints).toHaveLength(2);
      expect(call.context?.waterfallBounds).toBeDefined();
      expect(call.context?.waterfallPoints?.some((p) => p.posture === 'PQC_PROTECTED')).toBe(true);
      expect(call.context?.waterfallPoints?.some((p) => p.hasAnomaly)).toBe(true);
    }

    viewport.dispose();
  });

  it('re-frames waterfall overview on setPackets() only when in waterfall mode', () => {
    const doc = createMockDoc();
    const container = doc.createElement('div');
    const engine = createFakeEngine(true);

    const viewport = createViz3dViewport(container, {
      doc,
      packets: makePackets(),
      reducedMotion: true,
      sceneEngineFactory: engine.factory,
    });

    // setPackets while in constellation mode does not trigger waterfall framing
    viewport.setPackets(makeExpandedPackets());
    expect(engine.flyToCalls).toHaveLength(0);

    // Switch to waterfall mode (currently 3 packets), then update packets -> re-frames
    viewport.setMode('waterfall');
    expect(engine.flyToCalls).toHaveLength(1);
    expect(engine.flyToCalls[0]!.context?.waterfallPoints).toHaveLength(3);

    viewport.setPackets(makePackets());
    expect(engine.flyToCalls).toHaveLength(2);
    expect(engine.flyToCalls[1]!.preset).toBe('overview');
    expect(engine.flyToCalls[1]!.context?.waterfallPoints).toHaveLength(2);

    viewport.setPackets(makeExpandedPackets());
    expect(engine.flyToCalls).toHaveLength(3);
    expect(engine.flyToCalls[2]!.preset).toBe('overview');
    expect(engine.flyToCalls[2]!.context?.waterfallPoints).toHaveLength(3);
    expect(viewport.root.dataset.reducedMotion).toBe('true');

    viewport.dispose();
  });

  it('handles WebGL2 fallback cleanly in waterfall mode', () => {
    const doc = createMockDoc();
    const container = doc.createElement('div');
    const viewport = createViz3dViewport(container, {
      doc,
      packets: makePackets(),
      initialMode: 'waterfall',
    });

    expect(viewport.isFallback()).toBe(true);
    expect(viewport.getMode()).toBe('waterfall');
    viewport.setPackets(makeExpandedPackets());
    expect(viewport.getWaterfallScene().points).toHaveLength(3);

    viewport.dispose();
  });
});
