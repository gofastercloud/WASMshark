import * as THREE from 'three';
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';
import { EffectComposer } from 'three/examples/jsm/postprocessing/EffectComposer.js';
import { RenderPass } from 'three/examples/jsm/postprocessing/RenderPass.js';
import { UnrealBloomPass } from 'three/examples/jsm/postprocessing/UnrealBloomPass.js';
import type { SceneFilterMask } from '../model/filterSync.ts';
import type {
  CameraPreset,
  ColorMode,
  HoverTargetInfo,
  SelectionTarget,
  Vec3,
  Viz3dMode,
} from '../model/types.ts';
import {
  CameraTweenController,
  computeCameraPresetPose,
  type CameraPresetContext,
  type WaterfallFramingPoint,
} from './cameraPresets.ts';
import type { WaterfallWorldBounds } from '../waterfall/waterfallLayer.ts';

/** External playback clock state consumed by the frame loop and scene layers. */
export interface PlaybackClockState {
  readonly playing: boolean;
  readonly speed: number;
  readonly timeCursor: number;
}

/** Raycast pick payload returned by {@link SceneLayer.pick}. */
export interface ScenePickResult {
  readonly hoverInfo: HoverTargetInfo;
  readonly selectionTarget?: SelectionTarget;
  readonly worldPosition: Vec3;
  readonly distance: number;
}

/** Pluggable 3D visualization layer interface supporting mode switching and picking. */
export interface SceneLayer {
  readonly id: Viz3dMode;
  readonly root: THREE.Group;
  mount(scene: THREE.Scene): void;
  unmount(scene: THREE.Scene): void;
  update(deltaSec: number, clock: PlaybackClockState, reducedMotion: boolean): void;
  applyFilterMask?(mask: SceneFilterMask): void;
  setColorMode?(colorMode: ColorMode): void;
  pick?(raycaster: THREE.Raycaster): ScenePickResult | null;
  getWorldBounds?(): WaterfallWorldBounds;
  getWorldPoints?(): readonly WaterfallFramingPoint[];
  dispose(): void;
}

/** Configuration options for {@link createSceneEngine}. */
export interface SceneEngineOptions {
  readonly canvas: HTMLCanvasElement;
  readonly width?: number;
  readonly height?: number;
  readonly pixelRatio?: number;
  readonly backgroundColor?: number;
  readonly bloomStrength?: number;
  readonly bloomRadius?: number;
  readonly bloomThreshold?: number;
  readonly reducedMotion?: boolean;
  readonly autoStart?: boolean;
  readonly onHover?: (result: ScenePickResult | null) => void;
  readonly onSelect?: (result: ScenePickResult | null) => void;
  readonly onContextLost?: () => void;
  readonly onContextRestored?: () => void;
}

/** Structured fallback returned when WebGL2 is unavailable or context creation fails. */
export interface SceneEngineFallback {
  readonly status: 'fallback';
  readonly reason: 'webgl2_unavailable' | 'context_creation_failed';
  readonly message: string;
  dispose(): void;
}

/** Running Three.js WebGL2 engine handle with deterministic {@link dispose}. */
export interface SceneEngineReady {
  readonly status: 'ready';
  readonly renderer: THREE.WebGLRenderer;
  readonly scene: THREE.Scene;
  readonly camera: THREE.PerspectiveCamera;
  readonly controls: OrbitControls;
  readonly composer: EffectComposer;
  readonly renderPass: RenderPass;
  readonly bloomPass: UnrealBloomPass;
  readonly isReducedMotion: () => boolean;
  setLayer(layer: SceneLayer | null): void;
  getActiveLayer(): SceneLayer | null;
  setPlaybackState(clock: Partial<PlaybackClockState>): void;
  getPlaybackState(): PlaybackClockState;
  applyFilterMask(mask: SceneFilterMask): void;
  setColorMode(colorMode: ColorMode): void;
  flyToPreset(preset: CameraPreset, context?: CameraPresetContext): void;
  setBloomEnabled(enabled: boolean): void;
  resize(width: number, height: number): void;
  start(): void;
  stop(): void;
  renderFrame(deltaSec?: number): void;
  pickAtNdc(ndcX: number, ndcY: number): ScenePickResult | null;
  dispose(): void;
}

export type SceneEngineResult = SceneEngineReady | SceneEngineFallback;

const DEFAULT_BACKGROUND_COLOR = 0x050811;
const DEFAULT_BLOOM_STRENGTH = 0.65;
const DEFAULT_BLOOM_RADIUS = 0.45;
const DEFAULT_BLOOM_THRESHOLD = 0.25;
const MAX_DELTA_SEC = 0.1;

function detectReducedMotion(explicit?: boolean): {
  readonly initial: boolean;
  readonly mediaQuery: MediaQueryList | null;
} {
  if (explicit !== undefined) {
    return { initial: explicit, mediaQuery: null };
  }
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    return { initial: mq.matches, mediaQuery: mq };
  }
  return { initial: false, mediaQuery: null };
}

function acquireWebGL2Context(canvas: HTMLCanvasElement): WebGL2RenderingContext | null {
  if (typeof canvas.getContext !== 'function') {
    return null;
  }
  try {
    const ctx = canvas.getContext('webgl2', {
      antialias: true,
      alpha: false,
      powerPreference: 'high-performance',
    });
    return ctx as WebGL2RenderingContext | null;
  } catch {
    return null;
  }
}

/**
 * Creates a Three.js WebGL2 scene engine with `EffectComposer` + `UnrealBloomPass`
 * post-processing, damped `OrbitControls`, animated camera presets, and deterministic
 * `dispose()` teardown. Returns a structured fallback when WebGL2 is unavailable.
 */
export function createSceneEngine(options: SceneEngineOptions): SceneEngineResult {
  const { canvas } = options;
  const gl = acquireWebGL2Context(canvas);
  if (!gl) {
    return {
      status: 'fallback',
      reason: 'webgl2_unavailable',
      message: 'WebGL2 is unavailable in this browser or environment.',
      dispose: () => {},
    };
  }

  const width = Math.max(1, options.width ?? (canvas.clientWidth || 800));
  const height = Math.max(1, options.height ?? (canvas.clientHeight || 600));
  const dpr = Math.min(
    2,
    options.pixelRatio ?? (typeof window !== 'undefined' ? window.devicePixelRatio || 1 : 1),
  );

  let renderer: THREE.WebGLRenderer;
  try {
    renderer = new THREE.WebGLRenderer({
      canvas,
      context: gl,
      antialias: true,
      powerPreference: 'high-performance',
    });
  } catch {
    return {
      status: 'fallback',
      reason: 'context_creation_failed',
      message: 'Failed to initialize Three.js WebGL2 renderer.',
      dispose: () => {},
    };
  }

  renderer.setPixelRatio(dpr);
  renderer.setSize(width, height, false);
  renderer.toneMapping = THREE.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.05;

  const scene = new THREE.Scene();
  scene.background = new THREE.Color(options.backgroundColor ?? DEFAULT_BACKGROUND_COLOR);

  const ambientLight = new THREE.AmbientLight(0xb8d4ff, 0.75);
  const dirLight = new THREE.DirectionalLight(0xffffff, 0.9);
  dirLight.position.set(25, 45, 30);
  scene.add(ambientLight, dirLight);

  const camera = new THREE.PerspectiveCamera(50, width / height, 0.1, 2000);
  camera.position.set(32, 34, 48);

  const controls = new OrbitControls(camera, canvas);
  controls.enableDamping = true;
  controls.dampingFactor = 0.06;
  controls.minDistance = 4;
  controls.maxDistance = 450;
  controls.update();

  const baseBloomStrength = options.bloomStrength ?? DEFAULT_BLOOM_STRENGTH;
  const composer = new EffectComposer(renderer);
  const renderPass = new RenderPass(scene, camera);
  const bloomPass = new UnrealBloomPass(
    new THREE.Vector2(width, height),
    baseBloomStrength,
    options.bloomRadius ?? DEFAULT_BLOOM_RADIUS,
    options.bloomThreshold ?? DEFAULT_BLOOM_THRESHOLD,
  );
  composer.addPass(renderPass);
  composer.addPass(bloomPass);

  const { initial: initialReducedMotion, mediaQuery } = detectReducedMotion(
    options.reducedMotion,
  );
  let reducedMotion = initialReducedMotion;
  let disposed = false;
  let rafId: number | null = null;
  let lastFrameMs: number | null = null;
  let elapsedSec = 0;
  let activeLayer: SceneLayer | null = null;
  let clock: PlaybackClockState = { playing: true, speed: 1, timeCursor: 0 };

  const tweenController = new CameraTweenController();
  const raycaster = new THREE.Raycaster();
  const pointerNdc = new THREE.Vector2();

  const handleMediaChange = (event: MediaQueryListEvent): void => {
    reducedMotion = event.matches;
    if (reducedMotion) {
      bloomPass.strength = baseBloomStrength;
    }
  };
  if (mediaQuery && typeof mediaQuery.addEventListener === 'function') {
    mediaQuery.addEventListener('change', handleMediaChange);
  }

  const pickAtNdc = (ndcX: number, ndcY: number): ScenePickResult | null => {
    if (disposed || !activeLayer?.pick) {
      return null;
    }
    pointerNdc.set(ndcX, ndcY);
    raycaster.setFromCamera(pointerNdc, camera);
    return activeLayer.pick(raycaster);
  };

  const toNdc = (event: PointerEvent | MouseEvent): { x: number; y: number } | null => {
    if (typeof canvas.getBoundingClientRect !== 'function') {
      return null;
    }
    const rect = canvas.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) {
      return null;
    }
    return {
      x: ((event.clientX - rect.left) / rect.width) * 2 - 1,
      y: -((event.clientY - rect.top) / rect.height) * 2 + 1,
    };
  };

  const handlePointerMove = (event: Event): void => {
    if (!options.onHover) return;
    const ndc = toNdc(event as PointerEvent);
    if (ndc) {
      options.onHover(pickAtNdc(ndc.x, ndc.y));
    }
  };

  const handleClick = (event: Event): void => {
    if (!options.onSelect) return;
    const ndc = toNdc(event as MouseEvent);
    if (ndc) {
      options.onSelect(pickAtNdc(ndc.x, ndc.y));
    }
  };

  const handleContextLost = (event: Event): void => {
    event.preventDefault?.();
    stop();
    options.onContextLost?.();
  };

  const handleContextRestored = (): void => {
    options.onContextRestored?.();
  };

  if (typeof canvas.addEventListener === 'function') {
    canvas.addEventListener('pointermove', handlePointerMove);
    canvas.addEventListener('click', handleClick);
    canvas.addEventListener('webglcontextlost', handleContextLost);
    canvas.addEventListener('webglcontextrestored', handleContextRestored);
  }

  const renderFrame = (deltaSec = 1 / 60): void => {
    if (disposed) {
      return;
    }
    const clampedDelta = Math.min(MAX_DELTA_SEC, Math.max(0, deltaSec));
    elapsedSec += clampedDelta;

    tweenController.update(clampedDelta);
    controls.update();

    if (bloomPass.enabled) {
      bloomPass.strength = reducedMotion
        ? baseBloomStrength
        : baseBloomStrength + Math.sin(elapsedSec * 2.1) * 0.08;
    }

    activeLayer?.update(clampedDelta, clock, reducedMotion);
    composer.render();
  };

  const tick = (nowMs: number): void => {
    if (disposed || rafId === null) {
      return;
    }
    const deltaSec = lastFrameMs === null ? 1 / 60 : (nowMs - lastFrameMs) / 1000;
    lastFrameMs = nowMs;
    renderFrame(deltaSec);
    if (!disposed && rafId !== null && typeof requestAnimationFrame === 'function') {
      rafId = requestAnimationFrame(tick);
    }
  };

  const start = (): void => {
    if (disposed || rafId !== null || typeof requestAnimationFrame !== 'function') {
      return;
    }
    lastFrameMs = null;
    rafId = requestAnimationFrame(tick);
  };

  const stop = (): void => {
    if (rafId !== null && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(rafId);
    }
    rafId = null;
    lastFrameMs = null;
  };

  const resize = (nextWidth: number, nextHeight: number): void => {
    if (disposed) return;
    const safeW = Math.max(1, nextWidth);
    const safeH = Math.max(1, nextHeight);
    camera.aspect = safeW / safeH;
    camera.updateProjectionMatrix();
    renderer.setSize(safeW, safeH, false);
    composer.setSize(safeW, safeH);
    bloomPass.setSize(safeW, safeH);
  };

  const setLayer = (layer: SceneLayer | null): void => {
    if (disposed || activeLayer === layer) return;
    if (activeLayer) {
      activeLayer.unmount(scene);
    }
    activeLayer = layer;
    if (activeLayer) {
      activeLayer.mount(scene);
    }
  };

  const dispose = (): void => {
    if (disposed) {
      return;
    }
    disposed = true;
    stop();
    tweenController.cancel();

    if (mediaQuery && typeof mediaQuery.removeEventListener === 'function') {
      mediaQuery.removeEventListener('change', handleMediaChange);
    }
    if (typeof canvas.removeEventListener === 'function') {
      canvas.removeEventListener('pointermove', handlePointerMove);
      canvas.removeEventListener('click', handleClick);
      canvas.removeEventListener('webglcontextlost', handleContextLost);
      canvas.removeEventListener('webglcontextrestored', handleContextRestored);
    }

    if (activeLayer) {
      activeLayer.unmount(scene);
      activeLayer.dispose();
      activeLayer = null;
    }

    controls.dispose();
    bloomPass.dispose();
    renderPass.dispose?.();
    composer.dispose();
    renderer.dispose();
    scene.clear();
  };

  if (options.autoStart !== false) {
    start();
  }

  return {
    status: 'ready',
    renderer,
    scene,
    camera,
    controls,
    composer,
    renderPass,
    bloomPass,
    isReducedMotion: () => reducedMotion,
    setLayer,
    getActiveLayer: () => activeLayer,
    setPlaybackState: (next) => {
      clock = { ...clock, ...next };
    },
    getPlaybackState: () => clock,
    applyFilterMask: (mask) => {
      activeLayer?.applyFilterMask?.(mask);
    },
    setColorMode: (colorMode) => {
      activeLayer?.setColorMode?.(colorMode);
    },
    flyToPreset: (preset, context) => {
      const waterfallLayer =
        activeLayer && activeLayer.id === 'waterfall' ? activeLayer : null;
      const enrichedContext: CameraPresetContext = {
        ...context,
        aspect: context?.aspect ?? camera.aspect,
        fovDeg: context?.fovDeg ?? camera.fov,
        ...(waterfallLayer && !context?.waterfallPoints && waterfallLayer.getWorldPoints
          ? { waterfallPoints: waterfallLayer.getWorldPoints() }
          : {}),
        ...(waterfallLayer && !context?.waterfallBounds && waterfallLayer.getWorldBounds
          ? { waterfallBounds: waterfallLayer.getWorldBounds() }
          : {}),
      };
      const pose = computeCameraPresetPose(preset, enrichedContext);
      tweenController.flyTo(camera, controls, pose, { reducedMotion });
    },
    setBloomEnabled: (enabled) => {
      bloomPass.enabled = enabled;
    },
    resize,
    start,
    stop,
    renderFrame,
    pickAtNdc,
    dispose,
  };
}
