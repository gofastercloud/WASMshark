import * as THREE from 'three';
import type { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';
import type { CameraPreset, ConstellationGraph, Vec3 } from '../model/types.ts';

/** Target camera pose for preset transitions. */
export interface CameraPose {
  readonly position: Vec3;
  readonly target: Vec3;
}

/** Optional scene context used to frame camera presets dynamically. */
export interface CameraPresetContext {
  readonly graph?: ConstellationGraph;
  readonly selectedCenter?: Vec3;
  readonly selectedRadius?: number;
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

/**
 * Computes a deterministic {@link CameraPose} for the requested {@link CameraPreset}
 * using the current {@link ConstellationGraph} or selected entity bounds.
 */
export function computeCameraPresetPose(
  preset: CameraPreset,
  context: CameraPresetContext = {},
): CameraPose {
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
