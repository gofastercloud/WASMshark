import { describe, expect, it, vi } from 'vitest';
import * as THREE from 'three';
import { createApp, type WorkspaceDataset } from '../../../App.ts';
import { createMockDoc, type MockElement } from '../../../components/mockDom.ts';
import type {
  SceneEngineOptions,
  SceneEngineReady,
  SceneEngineResult,
  SceneLayer,
  ScenePickResult,
} from '../../engine/sceneEngine.ts';
import type { SceneFilterMask } from '../../model/filterSync.ts';
import { buildWaterfallLayout } from '../../model/layout.ts';
import type { TlsPostureValue } from '../../../filter/index.ts';
import type {
  CameraPreset,
  ColorMode,
  HoverTargetInfo,
  VizPacketInput,
} from '../../model/types.ts';
import { WaterfallLayer } from '../../waterfall/waterfallLayer.ts';
import { createControlsBar } from '../ControlsBar.ts';
import { createHoverHud } from '../HoverHud.ts';
import { createViz3dViewport } from '../Viz3dViewport.ts';

function makeSamplePackets(): VizPacketInput[] {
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
      tlsJa4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
      asnSrc: 'AS64512',
      asnOrgSrc: 'Local Lab',
      asnDst: 'AS13335',
      asnOrgDst: 'Cloudflare',
      ipSrc: '10.0.0.10',
      ipDst: '1.1.1.1',
      proto: 'tls',
      port: 443,
    },
    {
      index: 1,
      timestampSec: 1.02,
      length: 256,
      srcIp: '10.0.0.10',
      dstIp: '1.1.1.1',
      protocol: 'tls',
      srcPort: 50001,
      dstPort: 443,
      sessionId: 'sess-pqc',
      tlsPosture: 'hybrid',
      tlsPqc: true,
      asnSrc: 'AS64512',
      asnOrgSrc: 'Local Lab',
      asnDst: 'AS13335',
      asnOrgDst: 'Cloudflare',
      ipSrc: '10.0.0.10',
      ipDst: '1.1.1.1',
      proto: 'tls',
      port: 443,
    },
    {
      index: 2,
      timestampSec: 2.0,
      length: 128,
      srcIp: '10.0.0.20',
      dstIp: '8.8.8.8',
      protocol: 'dns',
      srcPort: 50002,
      dstPort: 53,
      dnsRcode: 'NXDOMAIN',
      asnSrc: 'AS64512',
      asnOrgSrc: 'Local Lab',
      asnDst: 'AS15169',
      asnOrgDst: 'Google',
      ipSrc: '10.0.0.20',
      ipDst: '8.8.8.8',
      proto: 'dns',
      port: 53,
    },
  ];
}

interface FakeEngineHarness {
  readonly factory: (options: SceneEngineOptions) => SceneEngineResult;
  readonly flyToCalls: Array<{ preset: CameraPreset }>;
  readonly appliedMasks: SceneFilterMask[];
  readonly colorModes: ColorMode[];
  readonly getActiveLayer: () => SceneLayer | null;
  readonly getDisposeCount: () => number;
  readonly triggerHover: (result: ScenePickResult | null) => void;
  readonly triggerSelect: (result: ScenePickResult | null) => void;
}

function createFakeEngineHarness(reducedMotion = false): FakeEngineHarness {
  let activeLayer: SceneLayer | null = null;
  let disposeCount = 0;
  let clock = { playing: true, speed: 1, timeCursor: 0 };
  let capturedOptions: SceneEngineOptions | null = null;
  const scene = new THREE.Scene();
  const flyToCalls: Array<{ preset: CameraPreset }> = [];
  const appliedMasks: SceneFilterMask[] = [];
  const colorModes: ColorMode[] = [];

  const factory = (options: SceneEngineOptions): SceneEngineResult => {
    capturedOptions = options;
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
      setPlaybackState: (next) => {
        clock = { ...clock, ...next };
      },
      getPlaybackState: () => clock,
      applyFilterMask: (mask) => {
        appliedMasks.push(mask);
        activeLayer?.applyFilterMask?.(mask);
      },
      setColorMode: (cm) => {
        colorModes.push(cm);
        activeLayer?.setColorMode?.(cm);
      },
      flyToPreset: (preset) => {
        flyToCalls.push({ preset });
      },
      setBloomEnabled: () => {},
      resize: () => {},
      start: () => {},
      stop: () => {},
      renderFrame: () => {},
      pickAtNdc: () => null,
      dispose: () => {
        disposeCount += 1;
        if (activeLayer) {
          activeLayer.unmount(scene);
          activeLayer.dispose();
          activeLayer = null;
        }
      },
    };
    return ready;
  };

  return {
    factory,
    flyToCalls,
    appliedMasks,
    colorModes,
    getActiveLayer: () => activeLayer,
    getDisposeCount: () => disposeCount,
    triggerHover: (res) => capturedOptions?.onHover?.(res),
    triggerSelect: (res) => capturedOptions?.onSelect?.(res),
  };
}

describe('Viz3d UI, Waterfall, HoverHud, ControlsBar & Bi-directional Sync', () => {
  it('renders all required HoverHud fields and hides when target is null', () => {
    const doc = createMockDoc();
    const container = doc.createElement('div');
    const hud = createHoverHud(container, { doc });

    expect(hud.root.hidden).toBe(true);

    const info: HoverTargetInfo = {
      kind: 'host',
      id: '10.0.0.10',
      ip: '10.0.0.10',
      asn: 'AS64512',
      org: 'Local Lab',
      packetCount: 12,
      byteCount: 4096,
      activeProtocols: ['TLS', 'QUIC'],
      ja4: ['t13d1516h2_8daaf6152771_e5627efa2ab1'],
      pqcBadge: 'PQC_PROTECTED',
      hasAnomaly: false,
    };

    hud.setTarget(info, { x: 100, y: 200 });
    expect(hud.root.hidden).toBe(false);
    const text = hud.root.textContent ?? '';
    expect(text).toContain('10.0.0.10');
    expect(text).toContain('AS64512');
    expect(text).toContain('Local Lab');
    expect(text).toContain('12 pkts');
    expect(text).toContain('4.0 KB');
    expect(text).toContain('TLS, QUIC');
    expect(text).toContain('t13d1516h2_8daaf6152771_e5627efa2ab1');
    expect(text).toContain('PQC Protected');

    hud.setTarget(null);
    expect(hud.root.hidden).toBe(true);
    hud.dispose();
  });

  it('handles ControlsBar mode, color, preset, reduced-motion, and playback scrubber transitions', () => {
    const doc = createMockDoc();
    const container = doc.createElement('div');
    const onModeChange = vi.fn();
    const onColorModeChange = vi.fn();
    const onCameraPreset = vi.fn();
    const onPlaybackChange = vi.fn();

    const bar = createControlsBar(container, {
      doc,
      reducedMotion: true,
      onModeChange,
      onColorModeChange,
      onCameraPreset,
      onPlaybackChange,
    });

    const root = bar.root as unknown as MockElement;
    expect(root.dataset.reducedMotion).toBe('true');

    // Mode switch to waterfall
    const waterfallBtn = root.findAll((el) => el.dataset.mode === 'waterfall')[0]!;
    waterfallBtn.click();
    expect(onModeChange).toHaveBeenCalledWith('waterfall');
    expect(bar.getState().mode).toBe('waterfall');

    // Color mode toggle to protocol
    const protoBtn = root.findAll((el) => el.dataset.colorMode === 'protocol')[0]!;
    protoBtn.click();
    expect(onColorModeChange).toHaveBeenCalledWith('protocol');
    expect(bar.getState().colorMode).toBe('protocol');

    // Camera presets
    const pqcPresetBtn = root.findAll((el) => el.dataset.preset === 'pqc_audit')[0]!;
    pqcPresetBtn.click();
    expect(onCameraPreset).toHaveBeenCalledWith('pqc_audit');

    // Playback scrubber: play/pause, speed, timeline scrub
    const playBtn = root.findAll((el) => el.classList.contains('viz3d-play-btn'))[0]!;
    expect(playBtn.textContent).toBe('Pause');
    playBtn.click();
    expect(bar.getState().playback.playing).toBe(false);
    expect(playBtn.textContent).toBe('Play');

    const speedSelect = root.findAll((el) => el.classList.contains('viz3d-speed-select'))[0]!;
    speedSelect.value = '2';
    speedSelect.dispatchEvent({ type: 'change' });
    expect(bar.getState().playback.speed).toBe(2);

    const scrubInput = root.findAll((el) => el.classList.contains('viz3d-scrub-input'))[0]!;
    scrubInput.value = '0.65';
    scrubInput.dispatchEvent({ type: 'input' });
    expect(bar.getState().playback.timeCursor).toBeCloseTo(0.65, 2);
    expect(onPlaybackChange).toHaveBeenLastCalledWith({
      playing: false,
      speed: 2,
      timeCursor: 0.65,
    });

    bar.dispose();
  });

  it('supports bi-directional sync without infinite loops and disposes cleanly on unmount', () => {
    const doc = createMockDoc();
    const container = doc.createElement('div');
    const packets = makeSamplePackets();
    const harness = createFakeEngineHarness(false);
    const emittedFilters: string[] = [];

    const viewport = createViz3dViewport(container, {
      doc,
      packets,
      sceneEngineFactory: harness.factory,
      onFilterEmit: (expr) => {
        emittedFilters.push(expr);
        // Simulate App.ts echoing the filter back into the viewport
        viewport.applyDisplayFilter(expr);
      },
    });

    // Click a 3D host -> emits filter, highlights neighbourhood, flies camera
    harness.triggerSelect({
      hoverInfo: {
        kind: 'host',
        id: '10.0.0.10',
        ip: '10.0.0.10',
        asn: 'AS64512',
        org: 'Local Lab',
        packetCount: 2,
        byteCount: 768,
        activeProtocols: ['TLS'],
        ja4: ['t13d1516h2_8daaf6152771_e5627efa2ab1'],
        pqcBadge: 'PQC_PROTECTED',
        hasAnomaly: false,
      },
      selectionTarget: { kind: 'host', ip: '10.0.0.10', ringId: 'AS64512' },
      worldPosition: { x: 4, y: 0, z: 2 },
      distance: 15,
    });

    expect(emittedFilters).toEqual(['ip == 10.0.0.10']);
    expect(harness.flyToCalls.some((c) => c.preset === 'selected_flow')).toBe(true);
    expect(viewport.getActiveFilterMask().highlightedNodeIds.has('10.0.0.10')).toBe(true);

    // Editing display-filter bar dims non-matching flows without re-emitting
    viewport.applyDisplayFilter('proto == dns');
    expect(emittedFilters).toHaveLength(1);
    const mask = viewport.getActiveFilterMask();
    expect(mask.hasActiveFilter).toBe(true);
    expect(mask.highlightedNodeIds.has('10.0.0.20')).toBe(true);
    expect(mask.dimmedNodeIds.has('10.0.0.10')).toBe(true);

    // Hover updates HoverHud
    harness.triggerHover({
      hoverInfo: {
        kind: 'point',
        id: 'pkt-2',
        srcIp: '10.0.0.20',
        dstIp: '8.8.8.8',
        asn: 'AS15169',
        org: 'Google',
        packetCount: 1,
        byteCount: 128,
        activeProtocols: ['DNS'],
        ja4: [],
        pqcBadge: 'WEAK_OR_DEPRECATED',
        hasAnomaly: true,
      },
      worldPosition: { x: 1, y: 0, z: 1 },
      distance: 10,
    });
    expect(viewport.hoverHud.root.hidden).toBe(false);
    expect(viewport.hoverHud.root.textContent).toContain('8.8.8.8');

    // Switch to Waterfall mode and verify WaterfallLayer is mounted
    viewport.setMode('waterfall');
    expect(harness.getActiveLayer()?.id).toBe('waterfall');

    // Unmount disposes sceneEngine cleanly
    viewport.dispose();
    expect(harness.getDisposeCount()).toBe(1);
  });

  it('renders accessible non-WebGL fallback summary when WebGL2 is unavailable and integrates with App.ts', () => {
    const doc = createMockDoc();
    const container = doc.createElement('div');
    const packets = makeSamplePackets();

    const dataset: WorkspaceDataset = {
      packets: packets.map((p) => ({
        row: {
          index: p.index,
          frameNumber: p.index + 1,
          timestampSec: p.timestampSec,
          srcIp: p.srcIp,
          dstIp: p.dstIp,
          protocol: p.protocol.toUpperCase(),
          length: p.length,
          info: `${p.protocol} packet`,
          tlsPosture: p.tlsPosture as TlsPostureValue | undefined,
        },
        filterRecord: p,
        sessionId: p.sessionId,
        dissection: [],
        bytes: new Uint8Array(0),
      })),
      streams: [],
    };

    const app = createApp(container, {
      doc,
      initialDataset: dataset,
    });

    // In Node mock DOM without WebGL2, fallback summary is shown
    expect(app.viz3dViewport.isFallback()).toBe(true);
    const rootMock = app.viz3dViewport.root as unknown as MockElement;
    const fallbackEl = rootMock.findAll((el) => el.classList.contains('viz3d-fallback'))[0]!;
    expect(fallbackEl.hidden).toBe(false);
    expect(fallbackEl.getAttribute('role')).toBe('region');
    expect(fallbackEl.textContent).toContain('WebGL2 Unavailable');

    // App filter updates propagate to 3D viewport mask
    app.applyFilter('proto == dns');
    expect(app.getFilteredPackets()).toHaveLength(1);
    expect(app.viz3dViewport.getActiveFilterMask().highlightedNodeIds.has('10.0.0.20')).toBe(
      true,
    );
    expect(app.viz3dViewport.getActiveFilterMask().dimmedNodeIds.has('10.0.0.10')).toBe(true);

    app.dispose();
  });

  it('builds and disposes WaterfallLayer cleanly with scrubbing and reduced motion', () => {
    const packets = makeSamplePackets();
    const wfScene = buildWaterfallLayout(packets);
    const layer = new WaterfallLayer({ colorMode: 'pqc' });
    const scene = new THREE.Scene();

    layer.setScene(wfScene);
    layer.mount(scene);
    expect(scene.children).toContain(layer.root);

    layer.update(0.05, { playing: true, speed: 1, timeCursor: 0.5 }, true);
    layer.setColorMode('protocol');
    layer.dispose();
    layer.dispose(); // idempotent
    expect(layer.root.children).toHaveLength(0);
  });
});
