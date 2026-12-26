import * as THREE from 'three';
import { resolveEntityColor } from '../model/colors.ts';
import type { SceneFilterMask, WaterfallFilterMask } from '../model/filterSync.ts';
import { buildHoverTargetInfo } from '../model/layout.ts';
import type {
  ColorMode,
  PqcPosture,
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

/** Axis-aligned world-space bounding box of a {@link WaterfallLayer}. */
export interface WaterfallWorldBounds {
  readonly min: Vec3;
  readonly max: Vec3;
  readonly center: Vec3;
  readonly size: Vec3;
}

/** World-space waterfall point with posture/anomaly metadata for framing. */
export interface WaterfallWorldPoint extends Vec3 {
  readonly packetIndex: number;
  readonly posture: PqcPosture;
  readonly hasAnomaly: boolean;
  readonly flowId: string;
}

/** Options for constructing {@link WaterfallLayer}. */
export interface WaterfallLayerOptions {
  readonly colorMode?: ColorMode;
  readonly timeSpan?: number;
  readonly maxHeight?: number;
  readonly maxDepth?: number;
}

interface PlacedPoint {
  readonly point: StrataPoint;
  readonly worldPos: Vec3;
  readonly isBurst: boolean;
  readonly isTlsHandshake: boolean;
}

const DEFAULT_TIME_SPAN = 26;
const DEFAULT_MAX_HEIGHT = 10;
const DEFAULT_MAX_DEPTH = 18;
const COMPACT_LANE_SPACING = 1.8;
const BURST_TIME_WINDOW_NORM = 0.035;

const EMPTY_BOUNDS: WaterfallWorldBounds = {
  min: { x: 0, y: 0, z: 0 },
  max: { x: 0, y: 0, z: 0 },
  center: { x: 0, y: 0, z: 0 },
  size: { x: 0, y: 0, z: 0 },
};

function createWaterfallLabelTexture(
  title: string,
  subtitle: string,
  accentHex = 'rgba(56, 189, 248, 0.55)',
): THREE.Texture {
  if (typeof document !== 'undefined') {
    const canvas = document.createElement('canvas');
    canvas.width = 384;
    canvas.height = 96;
    const ctx = canvas.getContext('2d');
    if (ctx) {
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      ctx.fillStyle = 'rgba(7, 12, 24, 0.8)';
      ctx.strokeStyle = accentHex;
      ctx.lineWidth = 2.5;
      ctx.fillRect(6, 8, canvas.width - 12, canvas.height - 16);
      ctx.strokeRect(6, 8, canvas.width - 12, canvas.height - 16);

      ctx.fillStyle = '#e2e8f0';
      ctx.font = 'bold 28px ui-monospace, SFMono-Regular, Menlo, monospace';
      ctx.textAlign = 'center';
      ctx.fillText(title.slice(0, 22), canvas.width / 2, 44);

      if (subtitle.length > 0) {
        ctx.fillStyle = '#94a3b8';
        ctx.font = '20px ui-sans-serif, system-ui, sans-serif';
        ctx.fillText(subtitle.slice(0, 28), canvas.width / 2, 74);
      }

      const tex = new THREE.CanvasTexture(canvas);
      tex.needsUpdate = true;
      return tex;
    }
  }
  const data = new Uint8Array([226, 232, 240, 255]);
  const fallback = new THREE.DataTexture(data, 1, 1, THREE.RGBAFormat);
  fallback.needsUpdate = true;
  return fallback;
}

function formatStratumLabel(protoUpper: string): string {
  if (protoUpper === 'TCP' || protoUpper === 'UDP') {
    return `${protoUpper} (L4)`;
  }
  return protoUpper;
}

function buildFloorGridGeometry(
  minX: number,
  maxX: number,
  minZ: number,
  maxZ: number,
  xDivisions: number,
  zDivisions: number,
): THREE.BufferGeometry {
  const vertices: number[] = [];
  const xStep = (maxX - minX) / Math.max(1, xDivisions);
  const zStep = (maxZ - minZ) / Math.max(1, zDivisions);

  for (let i = 0; i <= xDivisions; i++) {
    const x = minX + i * xStep;
    vertices.push(x, 0, minZ, x, 0, maxZ);
  }
  for (let j = 0; j <= zDivisions; j++) {
    const z = minZ + j * zStep;
    vertices.push(minX, 0, z, maxX, 0, z);
  }

  const geo = new THREE.BufferGeometry();
  geo.setAttribute('position', new THREE.Float32BufferAttribute(vertices, 3));
  return geo;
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
  private readonly maxHeight: number;
  private readonly maxDepth: number;
  private sceneData: WaterfallScene | null = null;
  private activeSceneMask: SceneFilterMask | null = null;
  private activeWaterfallMask: WaterfallFilterMask | null = null;
  private lastTimeCursor = 0;
  private pulsePhase = 0;
  private disposed = false;

  private readonly geometries: THREE.BufferGeometry[] = [];
  private readonly materials: THREE.Material[] = [];
  private readonly textures: THREE.Texture[] = [];

  private placedPoints: PlacedPoint[] = [];
  private handshakePoints: PlacedPoint[] = [];
  private anomalyPoints: PlacedPoint[] = [];
  private worldPoints: WaterfallWorldPoint[] = [];
  private worldBounds: WaterfallWorldBounds = EMPTY_BOUNDS;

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
  private playheadLine: THREE.Line<
    THREE.BufferGeometry,
    THREE.LineBasicMaterial
  > | null = null;

  private readonly scratchObject = new THREE.Object3D();
  private readonly scratchColor = new THREE.Color();

  constructor(options: WaterfallLayerOptions = {}) {
    this.root.name = 'waterfall-layer';
    this.colorMode = options.colorMode ?? 'pqc';
    this.timeSpan = Math.max(8, options.timeSpan ?? DEFAULT_TIME_SPAN);
    this.maxHeight = Math.max(4, options.maxHeight ?? DEFAULT_MAX_HEIGHT);
    this.maxDepth = Math.max(4, options.maxDepth ?? DEFAULT_MAX_DEPTH);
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

    let minRawY = Infinity;
    let maxRawY = -Infinity;
    let minRawZ = Infinity;
    let maxRawZ = -Infinity;
    const uniqueRawZ = new Set<number>();
    for (const pt of sceneData.points) {
      if (pt.position.y < minRawY) minRawY = pt.position.y;
      if (pt.position.y > maxRawY) maxRawY = pt.position.y;
      if (pt.position.z < minRawZ) minRawZ = pt.position.z;
      if (pt.position.z > maxRawZ) maxRawZ = pt.position.z;
      uniqueRawZ.add(pt.position.z);
    }

    const rawYSpan = maxRawY - minRawY;
    const rawZSpan = maxRawZ - minRawZ;
    const laneCount = Math.max(uniqueRawZ.size, sceneData.laneIds.length, 1);
    const targetZSpan =
      rawZSpan > 1e-6
        ? Math.min(
            this.maxDepth,
            Math.max(COMPACT_LANE_SPACING, (laneCount - 1) * COMPACT_LANE_SPACING),
          )
        : 0;

    const projectWorldPos = (pt: StrataPoint): Vec3 => ({
      x: (pt.position.x - 0.5) * this.timeSpan,
      y:
        rawYSpan > 1e-6
          ? ((pt.position.y - minRawY) / rawYSpan) * this.maxHeight
          : 0.5,
      z:
        rawZSpan > 1e-6
          ? ((pt.position.z - minRawZ) / rawZSpan - 0.5) * targetZSpan
          : 0,
    });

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

    let minX = Infinity;
    let maxX = -Infinity;
    let minY = Infinity;
    let maxY = -Infinity;
    let minZ = Infinity;
    let maxZ = -Infinity;

    this.placedPoints = sceneData.points.map((point) => {
      const protoUpper = point.protocol.toUpperCase();
      const isTlsHandshake =
        Boolean(point.ja4) || protoUpper === 'TLS' || protoUpper === 'QUIC';
      const worldPos = projectWorldPos(point);
      if (worldPos.x < minX) minX = worldPos.x;
      if (worldPos.x > maxX) maxX = worldPos.x;
      if (worldPos.y < minY) minY = worldPos.y;
      if (worldPos.y > maxY) maxY = worldPos.y;
      if (worldPos.z < minZ) minZ = worldPos.z;
      if (worldPos.z > maxZ) maxZ = worldPos.z;

      return {
        point,
        worldPos,
        isBurst: burstIndices.has(point.packetIndex),
        isTlsHandshake,
      };
    });

    this.worldBounds = {
      min: { x: minX, y: minY, z: minZ },
      max: { x: maxX, y: maxY, z: maxZ },
      center: {
        x: (minX + maxX) / 2,
        y: (minY + maxY) / 2,
        z: (minZ + maxZ) / 2,
      },
      size: {
        x: maxX - minX,
        y: maxY - minY,
        z: maxZ - minZ,
      },
    };

    this.worldPoints = this.placedPoints.map((item) => ({
      x: item.worldPos.x,
      y: item.worldPos.y,
      z: item.worldPos.z,
      packetIndex: item.point.packetIndex,
      posture: item.point.posture,
      hasAnomaly: item.point.hasAnomaly,
      flowId: item.point.flowId,
    }));

    this.handshakePoints = this.placedPoints.filter((p) => p.isTlsHandshake);
    this.anomalyPoints = this.placedPoints.filter((p) => p.point.hasAnomaly);

    // Strata reference floor grid sized to actual (X, Z) data footprint
    const gridPadX = 1.2;
    const gridPadZ = 1.2;
    const gridGeo = this.trackGeometry(
      buildFloorGridGeometry(
        minX - gridPadX,
        maxX + gridPadX,
        minZ - gridPadZ,
        maxZ + gridPadZ,
        12,
        Math.max(4, Math.min(12, laneCount + 1)),
      ),
    );
    const gridMat = this.trackMaterial(
      new THREE.LineBasicMaterial({
        color: 0x1e293b,
        transparent: true,
        opacity: 0.75,
      }),
    );
    const floorGrid = new THREE.LineSegments(gridGeo, gridMat);
    floorGrid.name = 'waterfall-floor-grid';
    floorGrid.position.set(0, -0.5, 0);
    this.root.add(floorGrid);

    // Flow ribbon lines along X (time) per flow lane
    for (const flowPts of byFlow.values()) {
      if (flowPts.length < 2) continue;
      const vertices: number[] = [];
      for (const pt of flowPts) {
        const wp = projectWorldPos(pt);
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
    const packetGeo = this.trackGeometry(new THREE.SphereGeometry(0.32, 12, 10));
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
      const hsGeo = this.trackGeometry(new THREE.OctahedronGeometry(0.46, 0));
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
      const anomGeo = this.trackGeometry(new THREE.ConeGeometry(0.38, 1.0, 8));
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

    // Compact time-scrub playhead: low-opacity translucent slice + crisp vertical cursor line
    const sliceHeight = Math.max(0.8, this.worldBounds.size.y + 0.6);
    const sliceDepth = Math.max(0.8, this.worldBounds.size.z + 0.6);
    const cursorX = this.resolveCursorX(this.lastTimeCursor);

    const playheadGeo = this.trackGeometry(
      new THREE.PlaneGeometry(sliceDepth, sliceHeight),
    );
    const playheadMat = this.trackMaterial(
      new THREE.MeshBasicMaterial({
        color: 0x38bdf8,
        transparent: true,
        opacity: 0.06,
        side: THREE.DoubleSide,
        depthWrite: false,
      }),
    );
    this.playheadMesh = new THREE.Mesh(playheadGeo, playheadMat);
    this.playheadMesh.name = 'waterfall-playhead';
    this.playheadMesh.rotation.y = Math.PI / 2;
    this.playheadMesh.position.set(
      cursorX,
      this.worldBounds.center.y,
      this.worldBounds.center.z,
    );
    this.root.add(this.playheadMesh);

    const halfSliceH = sliceHeight / 2;
    const frontZ = this.worldBounds.center.z + sliceDepth / 2;
    const lineGeo = this.trackGeometry(new THREE.BufferGeometry());
    lineGeo.setAttribute(
      'position',
      new THREE.Float32BufferAttribute(
        [
          0,
          this.worldBounds.center.y - halfSliceH,
          frontZ,
          0,
          this.worldBounds.center.y + halfSliceH,
          frontZ,
        ],
        3,
      ),
    );
    const lineMat = this.trackMaterial(
      new THREE.LineBasicMaterial({
        color: 0x38bdf8,
        transparent: true,
        opacity: 0.9,
      }),
    );
    this.playheadLine = new THREE.Line(lineGeo, lineMat);
    this.playheadLine.name = 'waterfall-playhead-line';
    this.playheadLine.position.set(cursorX, 0, 0);
    this.root.add(this.playheadLine);

    // Active protocol stratum labels along left edge
    const stratumBuckets = new Map<
      string,
      { sumY: number; count: number; color: string }
    >();
    for (const item of this.placedPoints) {
      const protoUpper = item.point.protocol.toUpperCase();
      const existing = stratumBuckets.get(protoUpper);
      if (existing) {
        existing.sumY += item.worldPos.y;
        existing.count += 1;
      } else {
        const spec = resolveEntityColor(
          'protocol',
          item.point.posture,
          item.point.protocol,
          item.point.hasAnomaly,
        );
        stratumBuckets.set(protoUpper, {
          sumY: item.worldPos.y,
          count: 1,
          color: spec.hex,
        });
      }
    }
    for (const [protoUpper, bucket] of stratumBuckets.entries()) {
      const avgY = bucket.sumY / bucket.count;
      const tex = this.trackTexture(
        createWaterfallLabelTexture(
          formatStratumLabel(protoUpper),
          `${bucket.count} pkt`,
          bucket.color,
        ),
      );
      const spriteMat = this.trackMaterial(
        new THREE.SpriteMaterial({
          map: tex,
          transparent: true,
          depthWrite: false,
        }),
      );
      const sprite = new THREE.Sprite(spriteMat);
      sprite.name = `waterfall-stratum-label-${protoUpper}`;
      sprite.position.set(minX - 1.8, avgY, this.worldBounds.center.z);
      sprite.scale.set(2.8, 0.72, 1);
      this.root.add(sprite);
    }

    // Flow / ASN lane labels along right edge
    const laneBuckets = new Map<
      string,
      { ringId: string; flowId: string; z: number }
    >();
    for (const item of this.placedPoints) {
      const laneKey = `${item.point.ringId}|${item.point.flowId}`;
      if (!laneBuckets.has(laneKey)) {
        laneBuckets.set(laneKey, {
          ringId: item.point.ringId,
          flowId: item.point.flowId,
          z: item.worldPos.z,
        });
      }
    }
    let laneLabelIdx = 0;
    for (const lane of laneBuckets.values()) {
      const tex = this.trackTexture(
        createWaterfallLabelTexture(lane.ringId, lane.flowId),
      );
      const spriteMat = this.trackMaterial(
        new THREE.SpriteMaterial({
          map: tex,
          transparent: true,
          depthWrite: false,
        }),
      );
      const sprite = new THREE.Sprite(spriteMat);
      sprite.name = `waterfall-lane-label-${laneLabelIdx++}`;
      sprite.position.set(maxX + 2.0, 0.15, lane.z);
      sprite.scale.set(3.0, 0.75, 1);
      this.root.add(sprite);
    }

    this.syncTransformsAndColors();
  }

  /** Returns the currently bound {@link WaterfallScene}. */
  getSceneData(): WaterfallScene | null {
    return this.sceneData;
  }

  /** Returns the normalized world-space bounding box of the active waterfall. */
  getWorldBounds(): WaterfallWorldBounds {
    return this.worldBounds;
  }

  /** Returns the normalized world-space points of the active waterfall. */
  getWorldPoints(): readonly WaterfallWorldPoint[] {
    return this.worldPoints;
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
      const cursorX = this.resolveCursorX(clampedCursor);
      if (this.playheadMesh) {
        this.playheadMesh.position.x = cursorX;
      }
      if (this.playheadLine) {
        this.playheadLine.position.x = cursorX;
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

  private resolveCursorX(clampedCursor: number): number {
    if (this.worldBounds.size.x > 1e-6) {
      return this.worldBounds.min.x + clampedCursor * this.worldBounds.size.x;
    }
    return this.worldBounds.center.x;
  }

  private trackGeometry<T extends THREE.BufferGeometry>(geo: T): T {
    this.geometries.push(geo);
    return geo;
  }

  private trackMaterial<T extends THREE.Material>(mat: T): T {
    this.materials.push(mat);
    return mat;
  }

  private trackTexture<T extends THREE.Texture>(tex: T): T {
    this.textures.push(tex);
    return tex;
  }

  private clearResources(): void {
    this.root.clear();
    for (const geo of this.geometries) geo.dispose();
    for (const mat of this.materials) mat.dispose();
    for (const tex of this.textures) tex.dispose();
    this.geometries.length = 0;
    this.materials.length = 0;
    this.textures.length = 0;
    this.placedPoints = [];
    this.handshakePoints = [];
    this.anomalyPoints = [];
    this.worldPoints = [];
    this.worldBounds = EMPTY_BOUNDS;
    this.packetMesh = null;
    this.handshakeMesh = null;
    this.anomalyMesh = null;
    this.playheadMesh = null;
    this.playheadLine = null;
  }
}
