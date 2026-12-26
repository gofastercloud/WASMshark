import * as THREE from 'three';
import type { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';
import type {
  CameraPreset,
  ConstellationGraph,
  PqcPosture,
  Vec3,
} from '../model/types.ts';
import type { WaterfallWorldBounds } from '../waterfall/waterfallLayer.ts';

/** Target camera pose for preset transitions. */
export interface CameraPose {
  readonly position: Vec3;
  readonly target: Vec3;
}

/** World-space point with optional posture/anomaly metadata for waterfall framing. */
export interface WaterfallFramingPoint extends Vec3 {
  readonly posture?: PqcPosture;
  readonly hasAnomaly?: boolean;
}

/** Optional scene context used to frame camera presets dynamically. */
export interface CameraPresetContext {
  readonly graph?: ConstellationGraph;
  readonly selectedCenter?: Vec3;
  readonly selectedRadius?: number;
  readonly waterfallPoints?: readonly WaterfallFramingPoint[];
  readonly waterfallBounds?: WaterfallWorldBounds;
  readonly aspect?: number;
  readonly fovDeg?: number;
}

/** Options controlling camera fly-to tweening. */
export interface CameraTweenOptions {
  readonly durationSec?: number;
  readonly reducedMotion?: boolean;
  readonly onComplete?: () => void;
}

interface ActiveTween {
  readonly camera: THREE.PerspectiveCamera;
  readonly controls: OrbitControls;
  readonly startPos: THREE.Vector3;
  readonly endPos: THREE.Vector3;
  readonly startTarget: THREE.Vector3;
  readonly endTarget: THREE.Vector3;
  readonly durationSec: number;
  elapsedSec: number;
  readonly onComplete?: () => void;
}

const DEFAULT_TWEEN_DURATION_SEC = 0.75;

function easeInOutCubic(t: number): number {
  return t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2;
}

function computeBoundingSphere(points: readonly Vec3[]): {
  readonly center: Vec3;
  readonly radius: number;
} {
  if (points.length === 0) {
    return { center: { x: 0, y: 0, z: 0 }, radius: 24 };
  }

  let minX = Infinity;
  let minY = Infinity;
  let minZ = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;
  let maxZ = -Infinity;

  for (const p of points) {
    if (p.x < minX) minX = p.x;
    if (p.y < minY) minY = p.y;
    if (p.z < minZ) minZ = p.z;
    if (p.x > maxX) maxX = p.x;
    if (p.y > maxY) maxY = p.y;
    if (p.z > maxZ) maxZ = p.z;
  }

  const center: Vec3 = {
    x: (minX + maxX) / 2,
    y: (minY + maxY) / 2,
    z: (minZ + maxZ) / 2,
  };
  const dx = maxX - minX;
  const dy = maxY - minY;
  const dz = maxZ - minZ;
  const radius = Math.max(12, Math.hypot(dx, dy, dz) * 0.55);

  return { center, radius };
}

function normalizeVec3(v: Vec3): Vec3 {
  const len = Math.hypot(v.x, v.y, v.z);
  if (len <= 1e-8) {
    return { x: 0, y: 0, z: 1 };
  }
  return { x: v.x / len, y: v.y / len, z: v.z / len };
}

function crossVec3(a: Vec3, b: Vec3): Vec3 {
  return {
    x: a.y * b.z - a.z * b.y,
    y: a.z * b.x - a.x * b.z,
    z: a.x * b.y - a.y * b.x,
  };
}

function dotVec3(a: Vec3, b: Vec3): number {
  return a.x * b.x + a.y * b.y + a.z * b.z;
}

function boundsCorners(bounds: WaterfallWorldBounds): Vec3[] {
  const { min, max } = bounds;
  return [
    { x: min.x, y: min.y, z: min.z },
    { x: max.x, y: min.y, z: min.z },
    { x: min.x, y: max.y, z: min.z },
    { x: max.x, y: max.y, z: min.z },
    { x: min.x, y: min.y, z: max.z },
    { x: max.x, y: min.y, z: max.z },
    { x: min.x, y: max.y, z: max.z },
    { x: max.x, y: max.y, z: max.z },
  ];
}

function computePointsCenter(points: readonly Vec3[]): Vec3 {
  if (points.length === 0) {
    return { x: 0, y: 0, z: 0 };
  }
  let minX = Infinity;
  let minY = Infinity;
  let minZ = Infinity;
  let maxX = -Infinity;
  let maxY = -Infinity;
  let maxZ = -Infinity;
  for (const p of points) {
    if (p.x < minX) minX = p.x;
    if (p.y < minY) minY = p.y;
    if (p.z < minZ) minZ = p.z;
    if (p.x > maxX) maxX = p.x;
    if (p.y > maxY) maxY = p.y;
    if (p.z > maxZ) maxZ = p.z;
  }
  return {
    x: (minX + maxX) / 2,
    y: (minY + maxY) / 2,
    z: (minZ + maxZ) / 2,
  };
}

function computeFrustumFitPose(
  points: readonly Vec3[],
  target: Vec3,
  viewDir: Vec3,
  aspect: number,
  fovDeg: number,
  minDistance = 8,
  fillRatio = 0.8,
): CameraPose {
  const safeAspect = Math.max(0.25, aspect);
  const safeFovDeg = THREE.MathUtils.clamp(fovDeg, 15, 120);
  const halfVFovRad = THREE.MathUtils.degToRad(safeFovDeg) / 2;
  const tanHalfVFov = Math.tan(halfVFovRad);
  const tanHalfHFov = tanHalfVFov * safeAspect;

  const dir = normalizeVec3(viewDir);
  const forward = { x: -dir.x, y: -dir.y, z: -dir.z };
  const worldUp = { x: 0, y: 1, z: 0 };
  const rightRaw = crossVec3(forward, worldUp);
  const right =
    Math.hypot(rightRaw.x, rightRaw.y, rightRaw.z) > 1e-6
      ? normalizeVec3(rightRaw)
      : { x: 1, y: 0, z: 0 };
  const camUp = normalizeVec3(crossVec3(right, forward));

  let requiredDist = minDistance;
  const pad = 0.85;
  for (const p of points) {
    const rel = { x: p.x - target.x, y: p.y - target.y, z: p.z - target.z };
    const u = Math.abs(dotVec3(rel, right)) + pad;
    const v = Math.abs(dotVec3(rel, camUp)) + pad;
    const w = dotVec3(rel, dir);
    const distH = w + u / (fillRatio * tanHalfHFov);
    const distV = w + v / (fillRatio * tanHalfVFov);
    if (distH > requiredDist) requiredDist = distH;
    if (distV > requiredDist) requiredDist = distV;
  }

  return {
    target,
    position: {
      x: target.x + dir.x * requiredDist,
      y: target.y + dir.y * requiredDist,
      z: target.z + dir.z * requiredDist,
    },
  };
}

function computeWaterfallPresetPose(
  preset: CameraPreset,
  context: CameraPresetContext,
): CameraPose {
  const aspect = context.aspect ?? 16 / 9;
  const fovDeg = context.fovDeg ?? 50;
  const wfPoints = context.waterfallPoints ?? [];
  const allPoints: readonly Vec3[] =
    wfPoints.length > 0
      ? wfPoints
      : context.waterfallBounds
        ? boundsCorners(context.waterfallBounds)
        : [{ x: 0, y: 0, z: 0 }];

  switch (preset) {
    case 'overview': {
      const target = context.waterfallBounds?.center ?? computePointsCenter(allPoints);
      return computeFrustumFitPose(
        allPoints,
        target,
        { x: 0.42, y: 0.48, z: 1.0 },
        aspect,
        fovDeg,
      );
    }

    case 'pqc_audit': {
      const pqcPoints = wfPoints.filter((p) => p.posture === 'PQC_PROTECTED');
      const focusPoints = pqcPoints.length > 0 ? pqcPoints : allPoints;
      const target = computePointsCenter(focusPoints);
      return computeFrustumFitPose(
        focusPoints,
        target,
        { x: -0.38, y: 0.42, z: 1.0 },
        aspect,
        fovDeg,
      );
    }

    case 'anomaly_focus': {
      const anomalyPoints = wfPoints.filter(
        (p) => p.hasAnomaly || p.posture === 'WEAK_OR_DEPRECATED',
      );
      const focusPoints = anomalyPoints.length > 0 ? anomalyPoints : allPoints;
      const target = computePointsCenter(focusPoints);
      return computeFrustumFitPose(
        focusPoints,
        target,
        { x: 0.35, y: 0.38, z: 1.0 },
        aspect,
        fovDeg,
      );
    }

    case 'selected_flow': {
      const target =
        context.selectedCenter ??
        context.waterfallBounds?.center ??
        computePointsCenter(allPoints);
      const radius = Math.max(4, context.selectedRadius ?? 8);
      const safeAspect = Math.max(0.25, aspect);
      const safeFovDeg = THREE.MathUtils.clamp(fovDeg, 15, 120);
      const tanHalfVFov = Math.tan(THREE.MathUtils.degToRad(safeFovDeg) / 2);
      const tanHalfHFov = tanHalfVFov * safeAspect;
      const dist = Math.max(8, radius / (0.8 * Math.min(tanHalfHFov, tanHalfVFov)));
      const dir = normalizeVec3({ x: 0.45, y: 0.42, z: 1.0 });
      return {
        target,
        position: {
          x: target.x + dir.x * dist,
          y: target.y + dir.y * dist,
          z: target.z + dir.z * dist,
        },
      };
    }
  }
}

/**
 * Computes a deterministic {@link CameraPose} for the requested {@link CameraPreset}
 * using the current {@link ConstellationGraph}, waterfall bounds/points, or selected entity bounds.
 */
export function computeCameraPresetPose(
  preset: CameraPreset,
  context: CameraPresetContext = {},
): CameraPose {
  if (
    (context.waterfallPoints && context.waterfallPoints.length > 0) ||
    context.waterfallBounds !== undefined
  ) {
    return computeWaterfallPresetPose(preset, context);
  }

  const graph = context.graph;

  switch (preset) {
    case 'overview': {
      const points = graph?.nodes.map((n) => n.position) ?? [];
      const { center, radius } = computeBoundingSphere(points);
      return {
        target: center,
        position: {
          x: center.x + radius * 0.85,
          y: center.y + radius * 0.95,
          z: center.z + radius * 1.35,
        },
      };
    }

    case 'pqc_audit': {
      const pqcNodes =
        graph?.nodes.filter((n) => n.posture === 'PQC_PROTECTED') ?? [];
      const fallbackNodes = graph?.nodes ?? [];
      const points = (pqcNodes.length > 0 ? pqcNodes : fallbackNodes).map(
        (n) => n.position,
      );
      const { center, radius } = computeBoundingSphere(points);
      return {
        target: center,
        position: {
          x: center.x - radius * 0.65,
          y: center.y + radius * 0.75,
          z: center.z + radius * 1.15,
        },
      };
    }

    case 'anomaly_focus': {
      const anomalyNodes =
        graph?.nodes.filter(
          (n) => n.hasAnomaly || n.posture === 'WEAK_OR_DEPRECATED',
        ) ?? [];
      const fallbackNodes = graph?.nodes ?? [];
      const points = (anomalyNodes.length > 0 ? anomalyNodes : fallbackNodes).map(
        (n) => n.position,
      );
      const { center, radius } = computeBoundingSphere(points);
      const zoomRadius = anomalyNodes.length > 0 ? Math.max(10, radius * 0.85) : radius;
      return {
        target: center,
        position: {
          x: center.x + zoomRadius * 0.55,
          y: center.y + zoomRadius * 0.65,
          z: center.z + zoomRadius * 1.05,
        },
      };
    }

    case 'selected_flow': {
      const center = context.selectedCenter ?? { x: 0, y: 0, z: 0 };
      const radius = Math.max(6, context.selectedRadius ?? 12);
      return {
        target: center,
        position: {
          x: center.x + radius * 0.8,
          y: center.y + radius * 0.7,
          z: center.z + radius * 1.1,
        },
      };
    }
  }
}

/**
 * Manages smooth cubic ease-in-out camera fly-to animations, snapping
 * immediately when `prefers-reduced-motion` is active.
 */
export class CameraTweenController {
  private activeTween: ActiveTween | null = null;

  /** Returns whether a camera fly-to animation is currently in progress. */
  isActive(): boolean {
    return this.activeTween !== null;
  }

  /** Cancels any in-flight camera tween without modifying the current pose. */
  cancel(): void {
    this.activeTween = null;
  }

  /**
   * Starts an animated fly-to transition to `pose`, or snaps immediately if
   * `reducedMotion` is `true` or `durationSec <= 0`.
   */
  flyTo(
    camera: THREE.PerspectiveCamera,
    controls: OrbitControls,
    pose: CameraPose,
    options: CameraTweenOptions = {},
  ): void {
    const durationSec = options.durationSec ?? DEFAULT_TWEEN_DURATION_SEC;
    if (options.reducedMotion || durationSec <= 0) {
      this.activeTween = null;
      camera.position.set(pose.position.x, pose.position.y, pose.position.z);
      controls.target.set(pose.target.x, pose.target.y, pose.target.z);
      camera.lookAt(controls.target);
      controls.update();
      options.onComplete?.();
      return;
    }

    this.activeTween = {
      camera,
      controls,
      startPos: camera.position.clone(),
      endPos: new THREE.Vector3(pose.position.x, pose.position.y, pose.position.z),
      startTarget: controls.target.clone(),
      endTarget: new THREE.Vector3(pose.target.x, pose.target.y, pose.target.z),
      durationSec,
      elapsedSec: 0,
      onComplete: options.onComplete,
    };
  }

  /** Advances the active camera tween by `deltaSec`. Returns `true` while active. */
  update(deltaSec: number): boolean {
    const tween = this.activeTween;
    if (!tween) {
      return false;
    }

    tween.elapsedSec += Math.max(0, deltaSec);
    const rawT = Math.min(1, tween.elapsedSec / tween.durationSec);
    const easedT = easeInOutCubic(rawT);

    tween.camera.position.lerpVectors(tween.startPos, tween.endPos, easedT);
    tween.controls.target.lerpVectors(tween.startTarget, tween.endTarget, easedT);
    tween.camera.lookAt(tween.controls.target);
    tween.controls.update();

    if (rawT >= 1) {
      const done = tween.onComplete;
      this.activeTween = null;
      done?.();
      return false;
    }

    return true;
  }
}
