import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as THREE from 'three';

const mockTracker = vi.hoisted(() => ({
  rendererDisposeCount: 0,
  controlsDisposeCount: 0,
  composerDisposeCount: 0,
  renderPassDisposeCount: 0,
  bloomPassDisposeCount: 0,
  composerRenderCount: 0,
  throwOnRendererConstruct: false,
}));

vi.mock('three', async () => {
  const actual = await vi.importActual<typeof import('three')>('three');

  class MockWebGLRenderer {
    public toneMapping = actual.NoToneMapping;
    public toneMappingExposure = 1;
    public domElement: HTMLCanvasElement;

    constructor(params?: { canvas?: HTMLCanvasElement }) {
      if (mockTracker.throwOnRendererConstruct) {
        throw new Error('WebGL2 context creation failed');
      }
      this.domElement = params?.canvas ?? ({} as HTMLCanvasElement);
    }

    setPixelRatio(): void {}
    setSize(): void {}
    render(): void {}
    dispose(): void {
      mockTracker.rendererDisposeCount += 1;
    }
  }

  return {
    ...actual,
    WebGLRenderer: MockWebGLRenderer,
  };
});

vi.mock('three/examples/jsm/controls/OrbitControls.js', () => ({
  OrbitControls: class MockOrbitControls {
    public enableDamping = false;
    public dampingFactor = 0.05;
    public minDistance = 0;
    public maxDistance = Infinity;
    public target = new THREE.Vector3();

    update(): void {}
    dispose(): void {
      mockTracker.controlsDisposeCount += 1;
    }
  },
}));

vi.mock('three/examples/jsm/postprocessing/EffectComposer.js', () => ({
  EffectComposer: class MockEffectComposer {
    public passes: unknown[] = [];

    addPass(pass: unknown): void {
      this.passes.push(pass);
    }
    setSize(): void {}
    render(): void {
      mockTracker.composerRenderCount += 1;
    }
    dispose(): void {
      mockTracker.composerDisposeCount += 1;
    }
  },
}));

vi.mock('three/examples/jsm/postprocessing/RenderPass.js', () => ({
  RenderPass: class MockRenderPass {
    public enabled = true;
    dispose(): void {
      mockTracker.renderPassDisposeCount += 1;
    }
  },
}));

vi.mock('three/examples/jsm/postprocessing/UnrealBloomPass.js', () => ({
  UnrealBloomPass: class MockUnrealBloomPass {
    public enabled = true;
    public strength: number;
    public radius: number;
    public threshold: number;

    constructor(_res: THREE.Vector2, strength: number, radius: number, threshold: number) {
      this.strength = strength;
      this.radius = radius;
      this.threshold = threshold;
    }
    setSize(): void {}
    dispose(): void {
      mockTracker.bloomPassDisposeCount += 1;
    }
  },
}));

import { ConstellationLayer } from '../../constellation/constellationLayer.ts';
import { computeSceneFilterMask } from '../../model/filterSync.ts';
import { buildConstellationLayout } from '../../model/layout.ts';
import type { VizPacketInput } from '../../model/types.ts';
import { computeCameraPresetPose } from '../cameraPresets.ts';
import { createSceneEngine } from '../sceneEngine.ts';

function makeSamplePackets(): VizPacketInput[] {
  return [
    {
      index: 0,
      timestampSec: 10.0,
      length: 512,
      srcIp: '10.0.0.10',
      dstIp: '1.1.1.1',
      protocol: 'tls',
      srcPort: 50001,
      dstPort: 443,
      sessionId: 'flow-pqc',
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
      index: 1,
      timestampSec: 11.0,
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

interface MockCanvasHandle {
  readonly canvas: HTMLCanvasElement;
  readonly activeListeners: Map<string, Set<EventListener>>;
}

function createMockCanvas(webgl2Available = true): MockCanvasHandle {
  const activeListeners = new Map<string, Set<EventListener>>();

  const canvas = {
    clientWidth: 1024,
    clientHeight: 768,
    getContext: vi.fn((contextId: string) =>
      contextId === 'webgl2' && webgl2Available ? ({} as WebGL2RenderingContext) : null,
    ),
    getBoundingClientRect: vi.fn(() => ({
      left: 0,
      top: 0,
      width: 1024,
      height: 768,
    })),
    addEventListener: vi.fn((type: string, listener: EventListener) => {
      let set = activeListeners.get(type);
      if (!set) {
        set = new Set();
        activeListeners.set(type, set);
      }
      set.add(listener);
    }),
    removeEventListener: vi.fn((type: string, listener: EventListener) => {
      activeListeners.get(type)?.delete(listener);
    }),
  } as unknown as HTMLCanvasElement;

  return { canvas, activeListeners };
}

describe('viz3d sceneEngine and ConstellationLayer', () => {
  let activeRafIds: Set<number>;
  let nextRafId: number;

  beforeEach(() => {
    mockTracker.rendererDisposeCount = 0;
    mockTracker.controlsDisposeCount = 0;
    mockTracker.composerDisposeCount = 0;
    mockTracker.renderPassDisposeCount = 0;
    mockTracker.bloomPassDisposeCount = 0;
    mockTracker.composerRenderCount = 0;
    mockTracker.throwOnRendererConstruct = false;

    activeRafIds = new Set();
    nextRafId = 1;

    vi.stubGlobal('requestAnimationFrame', vi.fn((_cb: FrameRequestCallback) => {
      const id = nextRafId++;
      activeRafIds.add(id);
      return id;
    }));
    vi.stubGlobal('cancelAnimationFrame', vi.fn((id: number) => {
      activeRafIds.delete(id);
    }));
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  it('degrades cleanly without throwing when WebGL2 is unavailable', () => {
    const { canvas } = createMockCanvas(false);
    const result = createSceneEngine({ canvas });

    expect(result.status).toBe('fallback');
    if (result.status === 'fallback') {
      expect(result.reason).toBe('webgl2_unavailable');
      expect(result.message.length).toBeGreaterThan(0);
      expect(() => result.dispose()).not.toThrow();
    }
    expect(activeRafIds.size).toBe(0);
  });

  it('degrades cleanly when WebGLRenderer construction fails', () => {
    mockTracker.throwOnRendererConstruct = true;
    const { canvas } = createMockCanvas(true);
    const result = createSceneEngine({ canvas });

    expect(result.status).toBe('fallback');
    if (result.status === 'fallback') {
      expect(result.reason).toBe('context_creation_failed');
      expect(() => result.dispose()).not.toThrow();
    }
  });

  it('disposes all Three.js geometries, materials, textures, passes, RAF loops, and listeners on unmount', () => {
    const { canvas, activeListeners } = createMockCanvas(true);
    const mediaListeners = new Set<(e: MediaQueryListEvent) => void>();

    vi.stubGlobal('window', {
      devicePixelRatio: 1,
      matchMedia: vi.fn(() => ({
        matches: false,
        addEventListener: (_type: string, fn: (e: MediaQueryListEvent) => void) => {
          mediaListeners.add(fn);
        },
        removeEventListener: (_type: string, fn: (e: MediaQueryListEvent) => void) => {
          mediaListeners.delete(fn);
        },
      })),
    });

    const geoDisposeSpy = vi.spyOn(THREE.BufferGeometry.prototype, 'dispose');
    const matDisposeSpy = vi.spyOn(THREE.Material.prototype, 'dispose');
    const texDisposeSpy = vi.spyOn(THREE.Texture.prototype, 'dispose');

    const engine = createSceneEngine({ canvas, autoStart: true });
    expect(engine.status).toBe('ready');
    if (engine.status !== 'ready') return;

    expect(activeRafIds.size).toBe(1);
    expect(mediaListeners.size).toBe(1);
    expect(activeListeners.get('pointermove')?.size).toBe(1);
    expect(activeListeners.get('click')?.size).toBe(1);

    const graph = buildConstellationLayout(makeSamplePackets());
    const layer = new ConstellationLayer();
    layer.setGraph(graph);
    engine.setLayer(layer);
    engine.renderFrame(0.016);

    const expectedGeoCount =
      graph.rings.length * 2 + // ring torus + halo circle per ring
      1 + // host instanced sphere
      graph.conduits.length + // conduit tubes
      1; // particle instanced sphere
    const expectedMatCount =
      graph.rings.length * 3 + // ring + halo + sprite label
      1 + // host material
      graph.conduits.length + // conduit tube materials
      1; // particle material
    const expectedTexCount =
      1 + // shared radial halo texture
      graph.rings.length; // sprite label texture per ring

    engine.dispose();
    // Second dispose call must be an idempotent no-op
    engine.dispose();

    expect(activeRafIds.size).toBe(0);
    expect(mediaListeners.size).toBe(0);
    for (const listeners of activeListeners.values()) {
      expect(listeners.size).toBe(0);
    }

    expect(mockTracker.controlsDisposeCount).toBe(1);
    expect(mockTracker.bloomPassDisposeCount).toBe(1);
    expect(mockTracker.renderPassDisposeCount).toBe(1);
    expect(mockTracker.composerDisposeCount).toBe(1);
    expect(mockTracker.rendererDisposeCount).toBe(1);

    expect(geoDisposeSpy).toHaveBeenCalledTimes(expectedGeoCount);
    expect(matDisposeSpy).toHaveBeenCalledTimes(expectedMatCount);
    expect(texDisposeSpy).toHaveBeenCalledTimes(expectedTexCount);
  });

  it('disables particle animation, bloom pulsing, and camera tweening under prefers-reduced-motion', () => {
    const { canvas } = createMockCanvas(true);
    const engine = createSceneEngine({
      canvas,
      reducedMotion: true,
      autoStart: false,
      bloomStrength: 0.7,
    });
    expect(engine.status).toBe('ready');
    if (engine.status !== 'ready') return;

    const graph = buildConstellationLayout(makeSamplePackets());
    const layer = new ConstellationLayer();
    layer.setGraph(graph);
    engine.setLayer(layer);

    // 1. Camera fly-to snaps immediately under reduced motion
    const targetPose = computeCameraPresetPose('pqc_audit', { graph });
    engine.flyToPreset('pqc_audit', { graph });
    expect(engine.camera.position.x).toBeCloseTo(targetPose.position.x, 5);
    expect(engine.camera.position.y).toBeCloseTo(targetPose.position.y, 5);
    expect(engine.camera.position.z).toBeCloseTo(targetPose.position.z, 5);

    // 2. Bloom strength stays constant (no pulsing) and particle matrices remain static
    const particlesMesh = layer.root.getObjectByName('constellation-particles') as THREE.InstancedMesh;
    expect(particlesMesh).toBeDefined();
    const matrixBefore = new THREE.Matrix4();
    const matrixAfter = new THREE.Matrix4();
    particlesMesh.getMatrixAt(0, matrixBefore);

    engine.renderFrame(0.05);
    const strength1 = engine.bloomPass.strength;
    engine.renderFrame(0.05);
    const strength2 = engine.bloomPass.strength;

    particlesMesh.getMatrixAt(0, matrixAfter);
    expect(strength1).toBe(0.7);
    expect(strength2).toBe(0.7);
    expect(matrixAfter.elements).toEqual(matrixBefore.elements);

    engine.dispose();
  });

  it('updates playback particles and dynamic filter masks without recreating geometries', () => {
    const { canvas } = createMockCanvas(true);
    const engine = createSceneEngine({
      canvas,
      reducedMotion: false,
      autoStart: false,
    });
    expect(engine.status).toBe('ready');
    if (engine.status !== 'ready') return;

    const graph = buildConstellationLayout(makeSamplePackets());
    const layer = new ConstellationLayer();
    layer.setGraph(graph);
    engine.setLayer(layer);

    const geoDisposeSpy = vi.spyOn(THREE.BufferGeometry.prototype, 'dispose');
    const particlesMesh = layer.root.getObjectByName('constellation-particles') as THREE.InstancedMesh;
    const before = new THREE.Matrix4();
    const after = new THREE.Matrix4();
    particlesMesh.getMatrixAt(0, before);

    // Playback advancing moves particles
    engine.setPlaybackState({ playing: true, speed: 2.0, timeCursor: 0.1 });
    engine.renderFrame(0.05);
    particlesMesh.getMatrixAt(0, after);
    expect(after.elements).not.toEqual(before.elements);

    // Dynamic filter mask & color mode update without disposing/recreating geometries
    const mask = computeSceneFilterMask(graph, [0]);
    engine.applyFilterMask(mask);
    engine.setColorMode('protocol');
    expect(geoDisposeSpy).not.toHaveBeenCalled();

    // Camera presets produce valid finite poses
    for (const preset of ['overview', 'pqc_audit', 'anomaly_focus', 'selected_flow'] as const) {
      const pose = computeCameraPresetPose(preset, {
        graph,
        selectedCenter: { x: 1, y: 2, z: 3 },
        selectedRadius: 10,
      });
      expect(Number.isFinite(pose.position.x)).toBe(true);
      expect(Number.isFinite(pose.target.z)).toBe(true);
    }

    engine.dispose();
  });
});
