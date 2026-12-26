import * as THREE from 'three';
import { resolveEntityColor } from '../model/colors.ts';
import type { SceneFilterMask } from '../model/filterSync.ts';
import { buildHoverTargetInfo } from '../model/layout.ts';
import type {
  AsnRing,
  ColorMode,
  ConstellationGraph,
  FlowConduit,
  HostNode,
  SelectionTarget,
} from '../model/types.ts';
import type {
  PlaybackClockState,
  SceneLayer,
  ScenePickResult,
} from '../engine/sceneEngine.ts';

interface ConduitVisual {
  readonly conduit: FlowConduit;
  readonly curve: THREE.CubicBezierCurve3;
  readonly mesh: THREE.Mesh<THREE.TubeGeometry, THREE.MeshStandardMaterial>;
  readonly baseOpacity: number;
}

interface RingVisual {
  readonly ring: AsnRing;
  readonly ringMesh: THREE.Mesh<THREE.TorusGeometry, THREE.MeshStandardMaterial>;
  readonly haloMesh: THREE.Mesh<THREE.CircleGeometry, THREE.MeshBasicMaterial>;
  readonly labelSprite: THREE.Sprite;
  readonly baseRingOpacity: number;
  readonly baseHaloOpacity: number;
}

interface ParticleSlot {
  readonly conduitId: string;
  readonly curve: THREE.CubicBezierCurve3;
  readonly phaseOffset: number;
  readonly speedFactor: number;
  readonly baseScale: number;
}

/** Options for constructing {@link ConstellationLayer}. */
export interface ConstellationLayerOptions {
  readonly colorMode?: ColorMode;
  readonly maxParticlesPerConduit?: number;
}

function createRadialHaloTexture(): THREE.Texture {
  if (typeof document !== 'undefined') {
    const canvas = document.createElement('canvas');
    canvas.width = 128;
    canvas.height = 128;
    const ctx = canvas.getContext('2d');
    if (ctx) {
      const grad = ctx.createRadialGradient(64, 64, 4, 64, 64, 64);
      grad.addColorStop(0, 'rgba(255, 255, 255, 0.55)');
      grad.addColorStop(0.55, 'rgba(255, 255, 255, 0.16)');
      grad.addColorStop(1, 'rgba(255, 255, 255, 0)');
      ctx.fillStyle = grad;
      ctx.fillRect(0, 0, 128, 128);
      const tex = new THREE.CanvasTexture(canvas);
      tex.needsUpdate = true;
      return tex;
    }
  }
  const data = new Uint8Array([255, 255, 255, 128]);
  const fallback = new THREE.DataTexture(data, 1, 1, THREE.RGBAFormat);
  fallback.needsUpdate = true;
  return fallback;
}

function createLabelTexture(title: string, subtitle: string): THREE.Texture {
  if (typeof document !== 'undefined') {
    const canvas = document.createElement('canvas');
    canvas.width = 512;
    canvas.height = 128;
    const ctx = canvas.getContext('2d');
    if (ctx) {
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      ctx.fillStyle = 'rgba(7, 12, 24, 0.78)';
      ctx.strokeStyle = 'rgba(56, 189, 248, 0.55)';
      ctx.lineWidth = 3;
      ctx.fillRect(8, 12, canvas.width - 16, canvas.height - 24);
      ctx.strokeRect(8, 12, canvas.width - 16, canvas.height - 24);

      ctx.fillStyle = '#e2e8f0';
      ctx.font = 'bold 34px ui-monospace, SFMono-Regular, Menlo, monospace';
      ctx.textAlign = 'center';
      ctx.fillText(title.slice(0, 26), canvas.width / 2, 58);

      ctx.fillStyle = '#94a3b8';
      ctx.font = '24px ui-sans-serif, system-ui, sans-serif';
      ctx.fillText(subtitle.slice(0, 34), canvas.width / 2, 96);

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

/**
 * Mode 1 (ASN Constellation) 3D visualization layer rendering orbital ASN/subnet
 * rings, volumetric halos, crisp sprite labels, host nodes, curved Bezier flow
 * conduits, and instanced GPU particle streams.
 */
//bsq:future-use gofastercloud/wasmshark#5
export class ConstellationLayer implements SceneLayer {
  public readonly id = 'constellation' as const;
  public readonly root = new THREE.Group();

  private colorMode: ColorMode;
  private readonly maxParticlesPerConduit: number;
  private graph: ConstellationGraph | null = null;
  private activeMask: SceneFilterMask | null = null;
  private particlePhase = 0;
  private disposed = false;

  private readonly geometries: THREE.BufferGeometry[] = [];
  private readonly materials: THREE.Material[] = [];
  private readonly textures: THREE.Texture[] = [];

  private readonly ringVisuals: RingVisual[] = [];
  private readonly conduitVisuals: ConduitVisual[] = [];
  private readonly conduitById = new Map<string, ConduitVisual>();
  private readonly particleSlots: ParticleSlot[] = [];

  private hostNodes: readonly HostNode[] = [];
  private hostInstancedMesh: THREE.InstancedMesh<
    THREE.SphereGeometry,
    THREE.MeshStandardMaterial
  > | null = null;
  private particleInstancedMesh: THREE.InstancedMesh<
    THREE.SphereGeometry,
    THREE.MeshBasicMaterial
  > | null = null;

  private readonly scratchObject = new THREE.Object3D();
  private readonly scratchColor = new THREE.Color();

  constructor(options: ConstellationLayerOptions = {}) {
    this.root.name = 'constellation-layer';
    this.colorMode = options.colorMode ?? 'pqc';
    this.maxParticlesPerConduit = Math.max(1, options.maxParticlesPerConduit ?? 10);
  }

  /** Builds or replaces the 3D scene objects for the given {@link ConstellationGraph}. */
  setGraph(graph: ConstellationGraph): void {
    if (this.disposed) return;
    this.clearResources();
    this.graph = graph;
    this.particlePhase = 0;

    if (graph.rings.length === 0 && graph.nodes.length === 0) {
      return;
    }

    const haloTexture = this.trackTexture(createRadialHaloTexture());

    // 1. Orbital ASN/subnet rings, volumetric halos, and sprite labels
    for (const ring of graph.rings) {
      const colorSpec = resolveEntityColor(
        this.colorMode,
        ring.posture,
        ring.protocols[0] ?? 'unknown',
        ring.hasAnomaly,
      );

      const ringGeo = this.trackGeometry(
        new THREE.TorusGeometry(ring.radius, 0.14, 10, 64),
      );
      const ringMat = this.trackMaterial(
        new THREE.MeshStandardMaterial({
          color: colorSpec.hex,
          emissive: colorSpec.emissiveHex,
          emissiveIntensity: colorSpec.emissiveIntensity * 0.65,
          transparent: true,
          opacity: colorSpec.opacity,
          roughness: 0.35,
          metalness: 0.2,
        }),
      );
      const ringMesh = new THREE.Mesh(ringGeo, ringMat);
      ringMesh.position.set(ring.center.x, ring.center.y, ring.center.z);
      ringMesh.rotation.x = Math.PI / 2;
      this.root.add(ringMesh);

      const haloGeo = this.trackGeometry(new THREE.CircleGeometry(ring.radius * 1.15, 48));
      const haloMat = this.trackMaterial(
        new THREE.MeshBasicMaterial({
          map: haloTexture,
          color: colorSpec.hex,
          transparent: true,
          opacity: 0.22,
          depthWrite: false,
          blending: THREE.AdditiveBlending,
          side: THREE.DoubleSide,
        }),
      );
      const haloMesh = new THREE.Mesh(haloGeo, haloMat);
      haloMesh.position.set(ring.center.x, ring.center.y - 0.05, ring.center.z);
      haloMesh.rotation.x = -Math.PI / 2;
      this.root.add(haloMesh);

      const labelTitle = ring.asn ?? ring.cidr ?? ring.id;
      const labelSub = `${ring.org} (${ring.hostIds.length} hosts)`;
      const labelTex = this.trackTexture(createLabelTexture(labelTitle, labelSub));
      const labelMat = this.trackMaterial(
        new THREE.SpriteMaterial({
          map: labelTex,
          transparent: true,
          depthWrite: false,
        }),
      );
      const labelSprite = new THREE.Sprite(labelMat);
      labelSprite.position.set(ring.center.x, ring.center.y + 3.2, ring.center.z);
      labelSprite.scale.set(11, 2.75, 1);
      this.root.add(labelSprite);

      this.ringVisuals.push({
        ring,
        ringMesh,
        haloMesh,
        labelSprite,
        baseRingOpacity: colorSpec.opacity,
        baseHaloOpacity: 0.22,
      });
    }

    // 2. Host endpoint nodes via InstancedMesh
    this.hostNodes = graph.nodes;
    if (graph.nodes.length > 0) {
      const hostGeo = this.trackGeometry(new THREE.SphereGeometry(1, 16, 12));
      const hostMat = this.trackMaterial(
        new THREE.MeshStandardMaterial({
          color: 0xffffff,
          roughness: 0.3,
          metalness: 0.25,
          transparent: true,
          opacity: 0.96,
        }),
      );
      const hostMesh = new THREE.InstancedMesh(hostGeo, hostMat, graph.nodes.length);
      hostMesh.name = 'constellation-hosts';

      for (let i = 0; i < graph.nodes.length; i++) {
        const node = graph.nodes[i]!;
        this.scratchObject.position.set(node.position.x, node.position.y, node.position.z);
        this.scratchObject.scale.setScalar(node.radius * 0.55);
        this.scratchObject.updateMatrix();
        hostMesh.setMatrixAt(i, this.scratchObject.matrix);

        const spec = resolveEntityColor(
          this.colorMode,
          node.posture,
          node.protocols[0] ?? 'unknown',
          node.hasAnomaly,
        );
        this.scratchColor.set(spec.hex);
        hostMesh.setColorAt(i, this.scratchColor);
      }
      hostMesh.instanceMatrix.needsUpdate = true;
      if (hostMesh.instanceColor) {
        hostMesh.instanceColor.needsUpdate = true;
      }
      this.hostInstancedMesh = hostMesh;
      this.root.add(hostMesh);
    }

    // 3. Curved Bezier flow conduits & GPU particle slots
    for (const conduit of graph.conduits) {
      const [p0, p1, p2, p3] = conduit.controlPoints;
      const curve = new THREE.CubicBezierCurve3(
        new THREE.Vector3(p0.x, p0.y, p0.z),
        new THREE.Vector3(p1.x, p1.y, p1.z),
        new THREE.Vector3(p2.x, p2.y, p2.z),
        new THREE.Vector3(p3.x, p3.y, p3.z),
      );
      const tubeRadius = Math.min(0.28, 0.06 + Math.log10(Math.max(1, conduit.byteCount)) * 0.03);
      const tubeGeo = this.trackGeometry(new THREE.TubeGeometry(curve, 28, tubeRadius, 8, false));
      const spec = resolveEntityColor(
        this.colorMode,
        conduit.posture,
        conduit.protocol,
        conduit.hasAnomaly,
      );
      const tubeMat = this.trackMaterial(
        new THREE.MeshStandardMaterial({
          color: spec.hex,
          emissive: spec.emissiveHex,
          emissiveIntensity: spec.emissiveIntensity * 0.55,
          transparent: true,
          opacity: spec.opacity * 0.72,
          roughness: 0.4,
        }),
      );
      const mesh = new THREE.Mesh(tubeGeo, tubeMat);
      this.root.add(mesh);

      const visual: ConduitVisual = {
        conduit,
        curve,
        mesh,
        baseOpacity: spec.opacity * 0.72,
      };
      this.conduitVisuals.push(visual);
      this.conduitById.set(conduit.id, visual);

      const particleCount = Math.min(
        this.maxParticlesPerConduit,
        Math.max(2, Math.ceil(Math.log2(conduit.packetCount + 1) * 2)),
      );
      const speedFactor = 0.25 + Math.min(0.9, Math.log10(Math.max(1, conduit.packetCount)) * 0.22);
      for (let p = 0; p < particleCount; p++) {
        this.particleSlots.push({
          conduitId: conduit.id,
          curve,
          phaseOffset: p / particleCount,
          speedFactor,
          baseScale: Math.min(0.32, 0.14 + tubeRadius * 0.7),
        });
      }
    }

    // 4. Instanced GPU particle streams
    if (this.particleSlots.length > 0) {
      const pGeo = this.trackGeometry(new THREE.SphereGeometry(1, 8, 8));
      const pMat = this.trackMaterial(
        new THREE.MeshBasicMaterial({
          color: 0xffffff,
          transparent: true,
          opacity: 0.95,
          blending: THREE.AdditiveBlending,
          depthWrite: false,
        }),
      );
      const pMesh = new THREE.InstancedMesh(pGeo, pMat, this.particleSlots.length);
      pMesh.name = 'constellation-particles';
      this.particleInstancedMesh = pMesh;
      this.root.add(pMesh);

      this.syncParticleColors();
      this.syncParticlePositions(0);
    }

    if (this.activeMask) {
      this.applyFilterMask(this.activeMask);
    }
  }

  mount(scene: THREE.Scene): void {
    if (!this.disposed) {
      scene.add(this.root);
    }
  }

  unmount(scene: THREE.Scene): void {
    scene.remove(this.root);
  }

  update(deltaSec: number, clock: PlaybackClockState, reducedMotion: boolean): void {
    if (this.disposed || !this.particleInstancedMesh) {
      return;
    }
    if (!reducedMotion && clock.playing) {
      this.particlePhase = (this.particlePhase + deltaSec * Math.max(0.05, clock.speed)) % 1000;
    }
    const effectivePhase = reducedMotion ? 0 : this.particlePhase + clock.timeCursor;
    this.syncParticlePositions(effectivePhase);
  }

  applyFilterMask(mask: SceneFilterMask): void {
    this.activeMask = mask;
    if (this.disposed) return;

    for (const rv of this.ringVisuals) {
      const highlighted = !mask.hasActiveFilter || mask.highlightedRingIds.has(rv.ring.id);
      rv.ringMesh.material.opacity = highlighted ? rv.baseRingOpacity : rv.baseRingOpacity * 0.2;
      rv.haloMesh.material.opacity = highlighted ? rv.baseHaloOpacity : rv.baseHaloOpacity * 0.2;
      rv.labelSprite.material.opacity = highlighted ? 1.0 : 0.25;
    }

    for (const cv of this.conduitVisuals) {
      const alpha = mask.conduitOpacity.get(cv.conduit.id) ?? 1.0;
      cv.mesh.material.opacity = cv.baseOpacity * alpha;
    }

    this.syncHostColors();
    this.syncParticleColors();
  }

  setColorMode(colorMode: ColorMode): void {
    if (this.colorMode === colorMode || this.disposed) {
      return;
    }
    this.colorMode = colorMode;

    for (const rv of this.ringVisuals) {
      const spec = resolveEntityColor(
        this.colorMode,
        rv.ring.posture,
        rv.ring.protocols[0] ?? 'unknown',
        rv.ring.hasAnomaly,
      );
      rv.ringMesh.material.color.set(spec.hex);
      rv.ringMesh.material.emissive.set(spec.emissiveHex);
      rv.haloMesh.material.color.set(spec.hex);
    }

    for (const cv of this.conduitVisuals) {
      const spec = resolveEntityColor(
        this.colorMode,
        cv.conduit.posture,
        cv.conduit.protocol,
        cv.conduit.hasAnomaly,
      );
      cv.mesh.material.color.set(spec.hex);
      cv.mesh.material.emissive.set(spec.emissiveHex);
    }

    this.syncHostColors();
    this.syncParticleColors();
  }

  pick(raycaster: THREE.Raycaster): ScenePickResult | null {
    if (this.disposed || !this.graph) {
      return null;
    }

    let bestDist = Infinity;
    let bestResult: ScenePickResult | null = null;

    if (this.hostInstancedMesh) {
      const hits = raycaster.intersectObject(this.hostInstancedMesh, false);
      const hit = hits[0];
      if (hit && hit.instanceId !== undefined && hit.distance < bestDist) {
        const node = this.hostNodes[hit.instanceId];
        if (node) {
          bestDist = hit.distance;
          const selectionTarget: SelectionTarget = {
            kind: 'host',
            ip: node.ip,
            ringId: node.ringId,
          };
          bestResult = {
            hoverInfo: buildHoverTargetInfo({ kind: 'host', node }),
            selectionTarget,
            worldPosition: { x: hit.point.x, y: hit.point.y, z: hit.point.z },
            distance: hit.distance,
          };
        }
      }
    }

    for (const cv of this.conduitVisuals) {
      const hits = raycaster.intersectObject(cv.mesh, false);
      const hit = hits[0];
      if (hit && hit.distance < bestDist) {
        bestDist = hit.distance;
        const c = cv.conduit;
        const selectionTarget: SelectionTarget = {
          kind: 'conduit',
          conduitId: c.id,
          srcIp: c.srcIp,
          dstIp: c.dstIp,
          protocol: c.protocol,
          dstPort: c.dstPort,
          sessionId: c.sessionId,
        };
        bestResult = {
          hoverInfo: buildHoverTargetInfo({ kind: 'conduit', conduit: c }),
          selectionTarget,
          worldPosition: { x: hit.point.x, y: hit.point.y, z: hit.point.z },
          distance: hit.distance,
        };
      }
    }

    for (const rv of this.ringVisuals) {
      const hits = raycaster.intersectObject(rv.ringMesh, false);
      const hit = hits[0];
      if (hit && hit.distance < bestDist) {
        bestDist = hit.distance;
        const r = rv.ring;
        const selectionTarget: SelectionTarget = {
          kind: 'ring',
          ringId: r.id,
          asn: r.asn,
          org: r.org,
          cidr: r.cidr,
        };
        bestResult = {
          hoverInfo: buildHoverTargetInfo({ kind: 'ring', ring: r }),
          selectionTarget,
          worldPosition: { x: hit.point.x, y: hit.point.y, z: hit.point.z },
          distance: hit.distance,
        };
      }
    }

    return bestResult;
  }

  dispose(): void {
    if (this.disposed) {
      return;
    }
    this.disposed = true;
    this.clearResources();
    this.graph = null;
    this.activeMask = null;
  }

  private syncHostColors(): void {
    if (!this.hostInstancedMesh) return;
    for (let i = 0; i < this.hostNodes.length; i++) {
      const node = this.hostNodes[i]!;
      const spec = resolveEntityColor(
        this.colorMode,
        node.posture,
        node.protocols[0] ?? 'unknown',
        node.hasAnomaly,
      );
      this.scratchColor.set(spec.hex);
      const opacity = this.activeMask?.nodeOpacity.get(node.id) ?? 1.0;
      if (opacity < 1.0) {
        this.scratchColor.multiplyScalar(Math.max(0.18, opacity));
      }
      this.hostInstancedMesh.setColorAt(i, this.scratchColor);
    }
    if (this.hostInstancedMesh.instanceColor) {
      this.hostInstancedMesh.instanceColor.needsUpdate = true;
    }
  }

  private syncParticleColors(): void {
    if (!this.particleInstancedMesh) return;
    for (let i = 0; i < this.particleSlots.length; i++) {
      const slot = this.particleSlots[i]!;
      const cv = this.conduitById.get(slot.conduitId);
      if (!cv) continue;
      const spec = resolveEntityColor(
        this.colorMode,
        cv.conduit.posture,
        cv.conduit.protocol,
        cv.conduit.hasAnomaly,
      );
      this.scratchColor.set(spec.hex);
      const opacity = this.activeMask?.conduitOpacity.get(slot.conduitId) ?? 1.0;
      if (opacity < 1.0) {
        this.scratchColor.multiplyScalar(Math.max(0.15, opacity));
      }
      this.particleInstancedMesh.setColorAt(i, this.scratchColor);
    }
    if (this.particleInstancedMesh.instanceColor) {
      this.particleInstancedMesh.instanceColor.needsUpdate = true;
    }
  }

  private syncParticlePositions(phase: number): void {
    if (!this.particleInstancedMesh) return;
    for (let i = 0; i < this.particleSlots.length; i++) {
      const slot = this.particleSlots[i]!;
      const rawT = (slot.phaseOffset + phase * slot.speedFactor) % 1;
      const t = rawT < 0 ? rawT + 1 : rawT;
      slot.curve.getPointAt(t, this.scratchObject.position);
      const opacity = this.activeMask?.conduitOpacity.get(slot.conduitId) ?? 1.0;
      const scale = opacity < 0.5 ? slot.baseScale * 0.45 : slot.baseScale;
      this.scratchObject.scale.setScalar(scale);
      this.scratchObject.updateMatrix();
      this.particleInstancedMesh.setMatrixAt(i, this.scratchObject.matrix);
    }
    this.particleInstancedMesh.instanceMatrix.needsUpdate = true;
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
    this.ringVisuals.length = 0;
    this.conduitVisuals.length = 0;
    this.conduitById.clear();
    this.particleSlots.length = 0;
    this.hostNodes = [];
    this.hostInstancedMesh = null;
    this.particleInstancedMesh = null;
  }
}
