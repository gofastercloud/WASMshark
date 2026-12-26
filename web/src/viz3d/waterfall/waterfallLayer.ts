import * as THREE from 'three';
import { resolveEntityColor } from '../model/colors.ts';
import type { SceneFilterMask, WaterfallFilterMask } from '../model/filterSync.ts';
import { buildHoverTargetInfo } from '../model/layout.ts';
import type {
  ColorMode,
  SelectionTarget,
  StrataPoint,
  Vec3,
  WaterfallScene,
} from '../model/types.ts';
import type {
  PlaybackClockState,
  SceneLayer,
  ScenePickResult,
} from '../engine/sceneEngine.ts';

/** Options for constructing {@link WaterfallLayer}. */
export interface WaterfallLayerOptions {
  readonly colorMode?: ColorMode;
  readonly timeSpan?: number;
}

interface PlacedPoint {
  readonly point: StrataPoint;
  readonly worldPos: Vec3;
  readonly isBurst: boolean;
  readonly isTlsHandshake: boolean;
}

const DEFAULT_TIME_SPAN = 60;
const BURST_TIME_WINDOW_NORM = 0.035;

function toWorldPosition(
  point: StrataPoint,
  timeSpan: number,
  zCenterOffset: number,
): Vec3 {
  return {
    x: (point.position.x - 0.5) * timeSpan,
    y: point.position.y,
    z: point.position.z - zCenterOffset,
  };
}

/**
 * Mode 2 (3D Time-Strata Waterfall) visualization layer rendering an interactive,
 * scrubbable 3D ribbon (`X` = time, `Y` = protocol/port stratum, `Z` = flow/ASN lane)
 * with packet burst emphasis, TLS handshake diamonds, and anomaly beacons.
 */
export class WaterfallLayer implements SceneLayer {
  public readonly id = 'waterfall' as const;
  public readonly root = new THREE.Group();

  private colorMode: ColorMode;
  private readonly timeSpan: number;
  private sceneData: WaterfallScene | null = null;
  private activeSceneMask: SceneFilterMask | null = null;
  private activeWaterfallMask: WaterfallFilterMask | null = null;
  private lastTimeCursor = 0;
  private pulsePhase = 0;
  private disposed = false;

  private readonly geometries: THREE.BufferGeometry[] = [];
  private readonly materials: THREE.Material[] = [];

  private placedPoints: PlacedPoint[] = [];
  private handshakePoints: PlacedPoint[] = [];
  private anomalyPoints: PlacedPoint[] = [];

  private packetMesh: THREE.InstancedMesh<
    THREE.SphereGeometry,
    THREE.MeshStandardMaterial
  > | null = null;
  private handshakeMesh: THREE.InstancedMesh<
    THREE.OctahedronGeometry,
    THREE.MeshStandardMaterial
  > | null = null;
  private anomalyMesh: THREE.InstancedMesh<
    THREE.ConeGeometry,
    THREE.MeshStandardMaterial
  > | null = null;
  private playheadMesh: THREE.Mesh<
    THREE.PlaneGeometry,
    THREE.MeshBasicMaterial
  > | null = null;

  private readonly scratchObject = new THREE.Object3D();
  private readonly scratchColor = new THREE.Color();

  constructor(options: WaterfallLayerOptions = {}) {
    this.root.name = 'waterfall-layer';
    this.colorMode = options.colorMode ?? 'pqc';
    this.timeSpan = Math.max(10, options.timeSpan ?? DEFAULT_TIME_SPAN);
  }

  /** Builds or replaces the 3D waterfall meshes for the given {@link WaterfallScene}. */
  setScene(sceneData: WaterfallScene): void {
    if (this.disposed) return;
    this.clearResources();
    this.sceneData = sceneData;
    this.pulsePhase = 0;

    if (sceneData.points.length === 0) {
      return;
    }

    let minZ = Infinity;
    let maxZ = -Infinity;
    let maxY = 4;
    for (const pt of sceneData.points) {
      if (pt.position.z < minZ) minZ = pt.position.z;
      if (pt.position.z > maxZ) maxZ = pt.position.z;
      if (pt.position.y > maxY) maxY = pt.position.y;
    }
    const zCenterOffset = Number.isFinite(minZ) ? (minZ + maxZ) / 2 : 0;
    const zSpan = Math.max(12, maxZ - minZ + 8);

    // Group points by flowId to detect packet bursts and build waterfall ribbons.
    const byFlow = new Map<string, StrataPoint[]>();
    for (const pt of sceneData.points) {
      const list = byFlow.get(pt.flowId);
      if (list) {
        list.push(pt);
      } else {
        byFlow.set(pt.flowId, [pt]);
      }
    }

    const burstIndices = new Set<number>();
    for (const flowPts of byFlow.values()) {
      flowPts.sort((a, b) => a.position.x - b.position.x);
      for (let i = 1; i < flowPts.length; i++) {
        const prev = flowPts[i - 1]!;
        const curr = flowPts[i]!;
        if (curr.position.x - prev.position.x <= BURST_TIME_WINDOW_NORM) {
          burstIndices.add(prev.packetIndex);
          burstIndices.add(curr.packetIndex);
        }
      }
    }

    this.placedPoints = sceneData.points.map((point) => {
      const protoUpper = point.protocol.toUpperCase();
      const isTlsHandshake =
        Boolean(point.ja4) || protoUpper === 'TLS' || protoUpper === 'QUIC';
      return {
        point,
        worldPos: toWorldPosition(point, this.timeSpan, zCenterOffset),
        isBurst: burstIndices.has(point.packetIndex),
        isTlsHandshake,
      };
    });

    this.handshakePoints = this.placedPoints.filter((p) => p.isTlsHandshake);
    this.anomalyPoints = this.placedPoints.filter((p) => p.point.hasAnomaly);

    // Strata reference floor grid
    const gridHelper = new THREE.GridHelper(
      Math.max(this.timeSpan, zSpan),
      16,
      0x1e293b,
      0x0f172a,
    );
    gridHelper.position.set(0, -0.5, 0);
    this.trackGeometry(gridHelper.geometry);
    if (Array.isArray(gridHelper.material)) {
      gridHelper.material.forEach((m) => this.trackMaterial(m));
    } else {
      this.trackMaterial(gridHelper.material);
    }
    this.root.add(gridHelper);

    // Flow ribbon lines along X (time) per flow lane
    for (const flowPts of byFlow.values()) {
      if (flowPts.length < 2) continue;
      const vertices: number[] = [];
      for (const pt of flowPts) {
        const wp = toWorldPosition(pt, this.timeSpan, zCenterOffset);
        vertices.push(wp.x, wp.y, wp.z);
      }
      const ribbonGeo = this.trackGeometry(new THREE.BufferGeometry());
      ribbonGeo.setAttribute(
        'position',
        new THREE.Float32BufferAttribute(vertices, 3),
      );
      const rep = flowPts[0]!;
      const spec = resolveEntityColor(
        this.colorMode,
        rep.posture,
        rep.protocol,
        rep.hasAnomaly,
      );
      const ribbonMat = this.trackMaterial(
        new THREE.LineBasicMaterial({
          color: new THREE.Color(spec.hex),
          transparent: true,
          opacity: 0.42,
        }),
      );
      const line = new THREE.Line(ribbonGeo, ribbonMat);
      line.name = `waterfall-ribbon-${rep.flowId}`;
      this.root.add(line);
    }

    // Instanced packet nodes
    const packetGeo = this.trackGeometry(new THREE.SphereGeometry(0.42, 12, 10));
    const packetMat = this.trackMaterial(
      new THREE.MeshStandardMaterial({
        color: 0xffffff,
        roughness: 0.3,
        metalness: 0.2,
      }),
    );
    this.packetMesh = new THREE.InstancedMesh(
      packetGeo,
      packetMat,
      this.placedPoints.length,
    );
    this.packetMesh.name = 'waterfall-packets';
    this.root.add(this.packetMesh);

    // Instanced TLS handshake diamonds
    if (this.handshakePoints.length > 0) {
      const hsGeo = this.trackGeometry(new THREE.OctahedronGeometry(0.62, 0));
      const hsMat = this.trackMaterial(
        new THREE.MeshStandardMaterial({
          color: 0xffffff,
          emissive: 0x00e5ff,
          emissiveIntensity: 0.45,
          roughness: 0.2,
          metalness: 0.35,
        }),
      );
      this.handshakeMesh = new THREE.InstancedMesh(
        hsGeo,
        hsMat,
        this.handshakePoints.length,
      );
      this.handshakeMesh.name = 'waterfall-tls-handshakes';
      this.root.add(this.handshakeMesh);
    }

    // Instanced anomaly / retransmission beacons
    if (this.anomalyPoints.length > 0) {
      const anomGeo = this.trackGeometry(new THREE.ConeGeometry(0.5, 1.35, 8));
      const anomMat = this.trackMaterial(
        new THREE.MeshStandardMaterial({
          color: 0xef4444,
          emissive: 0xff1744,
          emissiveIntensity: 0.85,
          roughness: 0.25,
          metalness: 0.2,
        }),
      );
      this.anomalyMesh = new THREE.InstancedMesh(
        anomGeo,
        anomMat,
        this.anomalyPoints.length,
      );
      this.anomalyMesh.name = 'waterfall-anomalies';
      this.root.add(this.anomalyMesh);
    }

    // Time-scrub playhead plane
    const planeHeight = Math.max(10, maxY + 4);
    const playheadGeo = this.trackGeometry(
      new THREE.PlaneGeometry(zSpan, planeHeight),
    );
    const playheadMat = this.trackMaterial(
      new THREE.MeshBasicMaterial({
        color: 0x38bdf8,
        transparent: true,
        opacity: 0.14,
        side: THREE.DoubleSide,
        depthWrite: false,
      }),
    );
    this.playheadMesh = new THREE.Mesh(playheadGeo, playheadMat);
    this.playheadMesh.name = 'waterfall-playhead';
    this.playheadMesh.rotation.y = Math.PI / 2;
    this.playheadMesh.position.set(
      (this.lastTimeCursor - 0.5) * this.timeSpan,
      planeHeight / 2 - 0.5,
      0,
    );
    this.root.add(this.playheadMesh);

    this.syncTransformsAndColors();
  }

  /** Returns the currently bound {@link WaterfallScene}. */
  getSceneData(): WaterfallScene | null {
    return this.sceneData;
  }

  mount(scene: THREE.Scene): void {
    if (!this.disposed) {
      scene.add(this.root);
    }
  }

  unmount(scene: THREE.Scene): void {
    scene.remove(this.root);
  }

  update(
    deltaSec: number,
    clock: PlaybackClockState,
    reducedMotion: boolean,
  ): void {
    if (this.disposed) return;

    const clampedCursor = Math.min(1, Math.max(0, clock.timeCursor));
    if (clampedCursor !== this.lastTimeCursor) {
      this.lastTimeCursor = clampedCursor;
      if (this.playheadMesh) {
        this.playheadMesh.position.x = (clampedCursor - 0.5) * this.timeSpan;
      }
      this.syncTransformsAndColors();
    }

    if (!reducedMotion && clock.playing) {
      this.pulsePhase += deltaSec * Math.max(0.1, clock.speed) * 2.8;
      if (this.anomalyMesh) {
        const pulse = 1 + Math.sin(this.pulsePhase) * 0.18;
        for (let i = 0; i < this.anomalyPoints.length; i++) {
          const item = this.anomalyPoints[i]!;
          const alpha = this.resolvePointOpacity(item.point);
          const scale = alpha < 0.5 ? 0.45 : pulse;
          this.scratchObject.position.set(
            item.worldPos.x,
            item.worldPos.y + 1.0,
            item.worldPos.z,
          );
          this.scratchObject.scale.setScalar(scale);
          this.scratchObject.updateMatrix();
          this.anomalyMesh.setMatrixAt(i, this.scratchObject.matrix);
        }
        this.anomalyMesh.instanceMatrix.needsUpdate = true;
      }
    }
  }

  applyFilterMask(mask: SceneFilterMask): void {
    if (this.disposed) return;
    this.activeSceneMask = mask;
    this.syncTransformsAndColors();
  }

  /** Applies an exact per-packet {@link WaterfallFilterMask} to all waterfall points. */
  applyWaterfallFilterMask(mask: WaterfallFilterMask | null): void {
    if (this.disposed) return;
    this.activeWaterfallMask = mask;
    this.syncTransformsAndColors();
  }

  setColorMode(colorMode: ColorMode): void {
    if (this.disposed || this.colorMode === colorMode) return;
    this.colorMode = colorMode;
    this.syncTransformsAndColors();
  }

  pick(raycaster: THREE.Raycaster): ScenePickResult | null {
    if (this.disposed || !this.packetMesh) {
      return null;
    }

    const hits = raycaster.intersectObject(this.packetMesh, false);
    const hit = hits[0];
    if (!hit || hit.instanceId === undefined) {
      return null;
    }

    const placed = this.placedPoints[hit.instanceId];
    if (!placed) {
      return null;
    }

    const pt = placed.point;
    const selectionTarget: SelectionTarget = {
      kind: 'point',
      packetIndex: pt.packetIndex,
      srcIp: pt.srcIp,
      dstIp: pt.dstIp,
      protocol: pt.protocol,
    };

    return {
      hoverInfo: buildHoverTargetInfo({
        kind: 'point',
        point: pt,
        asn: pt.ringId.startsWith('AS') ? pt.ringId : null,
        org: pt.ringId,
      }),
      selectionTarget,
      worldPosition: { x: hit.point.x, y: hit.point.y, z: hit.point.z },
      distance: hit.distance,
    };
  }

  dispose(): void {
    if (this.disposed) return;
    this.disposed = true;
    this.clearResources();
    this.sceneData = null;
    this.activeSceneMask = null;
    this.activeWaterfallMask = null;
  }

  private resolvePointOpacity(point: StrataPoint): number {
    if (this.activeWaterfallMask?.hasActiveFilter) {
      return this.activeWaterfallMask.pointOpacity.get(point.packetIndex) ?? 1.0;
    }
    if (this.activeSceneMask?.hasActiveFilter) {
      const nodeMatch =
        this.activeSceneMask.highlightedNodeIds.has(point.srcIp) ||
        this.activeSceneMask.highlightedNodeIds.has(point.dstIp);
      const ringMatch = this.activeSceneMask.highlightedRingIds.has(point.ringId);
      return nodeMatch || ringMatch ? 1.0 : 0.18;
    }
    return 1.0;
  }

  private isBehindScrubCursor(point: StrataPoint): boolean {
    if (this.lastTimeCursor <= 0 || this.lastTimeCursor >= 1) {
      return true;
    }
    return point.position.x <= this.lastTimeCursor + 0.005;
  }

  private syncTransformsAndColors(): void {
    if (this.packetMesh) {
      for (let i = 0; i < this.placedPoints.length; i++) {
        const item = this.placedPoints[i]!;
        const pt = item.point;
        const opacity = this.resolvePointOpacity(pt);
        const withinCursor = this.isBehindScrubCursor(pt);
        const burstBoost = item.isBurst ? 1.35 : 1.0;
        const sizeFactor =
          (0.85 + Math.min(1.4, Math.log10(Math.max(10, pt.length)) * 0.22)) *
          burstBoost *
          (opacity < 0.5 ? 0.5 : 1.0) *
          (withinCursor ? 1.0 : 0.55);

        this.scratchObject.position.set(
          item.worldPos.x,
          item.worldPos.y,
          item.worldPos.z,
        );
        this.scratchObject.scale.setScalar(sizeFactor);
        this.scratchObject.updateMatrix();
        this.packetMesh.setMatrixAt(i, this.scratchObject.matrix);

        const spec = resolveEntityColor(
          this.colorMode,
          pt.posture,
          pt.protocol,
          pt.hasAnomaly,
        );
        this.scratchColor.set(spec.hex);
        const brightness =
          Math.max(0.18, opacity) * (withinCursor ? 1.0 : 0.35);
        if (brightness < 1.0) {
          this.scratchColor.multiplyScalar(brightness);
        }
        this.packetMesh.setColorAt(i, this.scratchColor);
      }
      this.packetMesh.instanceMatrix.needsUpdate = true;
      if (this.packetMesh.instanceColor) {
        this.packetMesh.instanceColor.needsUpdate = true;
      }
    }

    if (this.handshakeMesh) {
      for (let i = 0; i < this.handshakePoints.length; i++) {
        const item = this.handshakePoints[i]!;
        const opacity = this.resolvePointOpacity(item.point);
        const withinCursor = this.isBehindScrubCursor(item.point);
        const scale =
          (opacity < 0.5 ? 0.45 : 1.0) * (withinCursor ? 1.0 : 0.5);

        this.scratchObject.position.set(
          item.worldPos.x,
          item.worldPos.y + 0.75,
          item.worldPos.z,
        );
        this.scratchObject.scale.setScalar(scale);
        this.scratchObject.updateMatrix();
        this.handshakeMesh.setMatrixAt(i, this.scratchObject.matrix);

        const spec = resolveEntityColor(
          this.colorMode,
          item.point.posture,
          item.point.protocol,
          item.point.hasAnomaly,
        );
        this.scratchColor.set(spec.hex);
        const brightness =
          Math.max(0.2, opacity) * (withinCursor ? 1.0 : 0.35);
        if (brightness < 1.0) {
          this.scratchColor.multiplyScalar(brightness);
        }
        this.handshakeMesh.setColorAt(i, this.scratchColor);
      }
      this.handshakeMesh.instanceMatrix.needsUpdate = true;
      if (this.handshakeMesh.instanceColor) {
        this.handshakeMesh.instanceColor.needsUpdate = true;
      }
    }

    if (this.anomalyMesh) {
      for (let i = 0; i < this.anomalyPoints.length; i++) {
        const item = this.anomalyPoints[i]!;
        const opacity = this.resolvePointOpacity(item.point);
        const scale = opacity < 0.5 ? 0.45 : 1.0;

        this.scratchObject.position.set(
          item.worldPos.x,
          item.worldPos.y + 1.0,
          item.worldPos.z,
        );
        this.scratchObject.scale.setScalar(scale);
        this.scratchObject.updateMatrix();
        this.anomalyMesh.setMatrixAt(i, this.scratchObject.matrix);
      }
      this.anomalyMesh.instanceMatrix.needsUpdate = true;
    }
  }

  private trackGeometry<T extends THREE.BufferGeometry>(geo: T): T {
    this.geometries.push(geo);
    return geo;
  }

  private trackMaterial<T extends THREE.Material>(mat: T): T {
    this.materials.push(mat);
    return mat;
  }

  private clearResources(): void {
    this.root.clear();
    for (const geo of this.geometries) geo.dispose();
    for (const mat of this.materials) mat.dispose();
    this.geometries.length = 0;
    this.materials.length = 0;
    this.placedPoints = [];
    this.handshakePoints = [];
    this.anomalyPoints = [];
    this.packetMesh = null;
    this.handshakeMesh = null;
    this.anomalyMesh = null;
    this.playheadMesh = null;
  }
}
