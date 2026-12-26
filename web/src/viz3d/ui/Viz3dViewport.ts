import type { AsnResolver } from '../../asn/index.ts';
import { ConstellationLayer } from '../constellation/constellationLayer.ts';
import {
  createSceneEngine,
  type SceneEngineOptions,
  type SceneEngineResult,
  type ScenePickResult,
} from '../engine/sceneEngine.ts';
import type { CameraPresetContext } from '../engine/cameraPresets.ts';
import {
  computeSceneFilterMask,
  computeWaterfallFilterMask,
  evaluateAndComputeSceneMask,
  selectionToFilterExpr,
  type SceneFilterMask,
} from '../model/filterSync.ts';
import { buildConstellationLayout, buildWaterfallLayout } from '../model/layout.ts';
import type {
  ColorMode,
  ConstellationGraph,
  HoverTargetInfo,
  SelectionTarget,
  Vec3,
  Viz3dMode,
  VizPacketInput,
  WaterfallScene,
} from '../model/types.ts';
import { WaterfallLayer } from '../waterfall/waterfallLayer.ts';
import { createControlsBar, type ControlsBarHandle } from './ControlsBar.ts';
import { createHoverHud, type HoverHudHandle } from './HoverHud.ts';

/** Configuration options for {@link createViz3dViewport}. */
export interface Viz3dViewportOptions {
  readonly packets?: readonly VizPacketInput[];
  readonly asnResolver?: AsnResolver;
  readonly initialMode?: Viz3dMode;
  readonly initialColorMode?: ColorMode;
  readonly reducedMotion?: boolean;
  readonly doc?: Document;
  readonly sceneEngineFactory?: (options: SceneEngineOptions) => SceneEngineResult;
  readonly onFilterEmit?: (filterExpr: string, target: SelectionTarget) => void;
}

/** Imperative handle for the 3D visualization viewport. */
export interface Viz3dViewportHandle {
  readonly root: HTMLElement;
  readonly controlsBar: ControlsBarHandle;
  readonly hoverHud: HoverHudHandle;
  readonly engine: SceneEngineResult;
  setPackets(packets: readonly VizPacketInput[]): void;
  applyDisplayFilter(filterExpr: string): void;
  setMode(mode: Viz3dMode): void;
  setColorMode(colorMode: ColorMode): void;
  getMode(): Viz3dMode;
  getGraph(): ConstellationGraph;
  getWaterfallScene(): WaterfallScene;
  getActiveFilterMask(): SceneFilterMask;
  isFallback(): boolean;
  dispose(): void;
}

function computeNeighbourhoodMask(
  graph: ConstellationGraph,
  target: SelectionTarget,
): SceneFilterMask {
  const matchedIndices = new Set<number>();

  if (target.kind === 'host') {
    for (const conduit of graph.conduits) {
      if (conduit.srcIp === target.ip || conduit.dstIp === target.ip) {
        for (const idx of conduit.packetIndices) matchedIndices.add(idx);
      }
    }
    for (const node of graph.nodes) {
      if (node.ip === target.ip) {
        for (const idx of node.packetIndices) matchedIndices.add(idx);
      }
    }
  } else if (target.kind === 'ring') {
    const ring = graph.rings.find((r) => r.id === target.ringId);
    const ringHosts = new Set(ring?.hostIds ?? []);
    for (const node of graph.nodes) {
      if (node.ringId === target.ringId || ringHosts.has(node.id)) {
        for (const idx of node.packetIndices) matchedIndices.add(idx);
      }
    }
    for (const conduit of graph.conduits) {
      if (conduit.srcRingId === target.ringId || conduit.dstRingId === target.ringId) {
        for (const idx of conduit.packetIndices) matchedIndices.add(idx);
      }
    }
  } else if (target.kind === 'conduit') {
    const conduit = graph.conduits.find((c) => c.id === target.conduitId);
    if (conduit) {
      for (const idx of conduit.packetIndices) matchedIndices.add(idx);
    }
  } else {
    matchedIndices.add(target.packetIndex);
    for (const conduit of graph.conduits) {
      if (conduit.srcIp === target.srcIp && conduit.dstIp === target.dstIp) {
        for (const idx of conduit.packetIndices) matchedIndices.add(idx);
      }
    }
  }

  return computeSceneFilterMask(graph, matchedIndices, { forceActive: true });
}

function renderFallbackSummary(
  el: HTMLElement,
  doc: Document,
  graph: ConstellationGraph,
  reasonMessage: string,
): void {
  const title = doc.createElement('h3');
  title.className = 'viz3d-fallback-title';
  title.textContent = '3D Topology Summary (WebGL2 Unavailable)';

  const note = doc.createElement('p');
  note.className = 'viz3d-fallback-note';
  note.textContent = reasonMessage;

  let pqcCount = 0;
  let classicalCount = 0;
  let weakCount = 0;
  let anomalyCount = 0;
  for (const node of graph.nodes) {
    if (node.posture === 'PQC_PROTECTED') pqcCount += 1;
    else if (node.posture === 'WEAK_OR_DEPRECATED') weakCount += 1;
    else classicalCount += 1;
    if (node.hasAnomaly) anomalyCount += 1;
  }

  const stats = doc.createElement('p');
  stats.className = 'viz3d-fallback-stats';
  stats.textContent =
    `ASN Rings: ${graph.rings.length} | Hosts: ${graph.nodes.length} | ` +
    `Flows: ${graph.conduits.length} | Packets: ${graph.totalPackets} (${graph.totalBytes} B)`;

  const posture = doc.createElement('p');
  posture.className = 'viz3d-fallback-posture';
  posture.textContent =
    `PQC Protected: ${pqcCount} | Classical/Offered: ${classicalCount} | ` +
    `Weak/Deprecated: ${weakCount} | Anomalies: ${anomalyCount}`;

  el.replaceChildren(title, note, stats, posture);
}

/**
 * Finds the first descendant element (or `root` itself) matching `className`.
 * Works with both real DOM elements and `MockElement`.
 */
export function findElementByClass(
  root: HTMLElement,
  className: string,
): HTMLElement | null {
  if (root.classList?.contains(className)) {
    return root;
  }
  for (const child of Array.from(root.children ?? [])) {
    const match = findElementByClass(child as HTMLElement, className);
    if (match) {
      return match;
    }
  }
  return null;
}

/**
 * Runs a DOM state update inside `document.startViewTransition()` when supported
 * and reduced motion is not preferred, falling back to synchronous execution.
 */
export function runWithViewTransition(
  doc: Document,
  update: () => void,
  reducedMotion = false,
): void {
  const prefersReduced =
    reducedMotion ||
    (typeof window !== 'undefined' &&
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches);

  const vtDoc = doc as Document & {
    startViewTransition?: (callback: () => void) => unknown;
  };

  if (!prefersReduced && typeof vtDoc.startViewTransition === 'function') {
    try {
      vtDoc.startViewTransition(update);
      return;
    } catch {
      // Fallback to synchronous update when view transition cannot start.
    }
  }
  update();
}

/**
 * Creates the 3D visualization viewport hosting {@link ControlsBarHandle},
 * {@link HoverHudHandle}, {@link ConstellationLayer}, {@link WaterfallLayer},
 * WebGL2 fallback summary, and bi-directional inspector filter sync.
 */
export function createViz3dViewport(
  container: HTMLElement,
  options: Viz3dViewportOptions = {},
): Viz3dViewportHandle {
  const doc = options.doc ?? document;
  let disposed = false;

  let packets: readonly VizPacketInput[] = options.packets ?? [];
  let mode: Viz3dMode = options.initialMode ?? 'constellation';
  let colorMode: ColorMode = options.initialColorMode ?? 'pqc';
  let activeFilterExpr = '';
  let lastSelectedCenter: Vec3 | undefined;

  let graph = buildConstellationLayout(packets, { asnResolver: options.asnResolver });
  let waterfallScene = buildWaterfallLayout(packets);
  let activeMask = computeSceneFilterMask(
    graph,
    packets.map((p) => p.index),
    { forceActive: false },
  );

  const root = doc.createElement('section');
  root.className = 'viz3d-viewport';
  root.setAttribute('aria-label', '3D Network & PQC Topology Viewport');
  root.dataset.mode = mode;

  const controlsHost = doc.createElement('div');
  controlsHost.className = 'viz3d-controls-host';

  const stageHost = doc.createElement('div');
  stageHost.className = 'viz3d-stage-host';

  const canvas = doc.createElement('canvas') as HTMLCanvasElement;
  canvas.className = 'viz3d-canvas';

  const hudHost = doc.createElement('div');
  hudHost.className = 'viz3d-hud-host';

  const fallbackEl = doc.createElement('div');
  fallbackEl.className = 'viz3d-fallback';
  fallbackEl.setAttribute('role', 'region');
  fallbackEl.setAttribute('aria-label', '3D Topology Fallback Summary');
  fallbackEl.hidden = true;

  stageHost.append(canvas, hudHost, fallbackEl);
  root.append(controlsHost, stageHost);
  container.replaceChildren(root);

  const constellationLayer = new ConstellationLayer({ colorMode });
  const waterfallLayer = new WaterfallLayer({ colorMode });
  const hoverHud = createHoverHud(hudHost, { doc });

  const handleHover = (result: ScenePickResult | null): void => {
    if (disposed) return;
    const info: HoverTargetInfo | null = result?.hoverInfo ?? null;
    hoverHud.setTarget(info);
  };

  const handleSelect = (result: ScenePickResult | null): void => {
    if (disposed || !result?.selectionTarget) return;
    const target = result.selectionTarget;
    lastSelectedCenter = result.worldPosition;

    const neighbourhoodMask = computeNeighbourhoodMask(graph, target);
    activeMask = neighbourhoodMask;
    constellationLayer.applyFilterMask(neighbourhoodMask);
    waterfallLayer.applyFilterMask(neighbourhoodMask);

    if (engine.status === 'ready') {
      engine.applyFilterMask(neighbourhoodMask);
      engine.flyToPreset('selected_flow', {
        graph,
        selectedCenter: result.worldPosition,
        selectedRadius: 12,
      });
    }

    const expr = selectionToFilterExpr(target);
    if (expr.length > 0 && expr !== activeFilterExpr) {
      activeFilterExpr = expr;
      options.onFilterEmit?.(expr, target);
    }
  };

  const engineFactory = options.sceneEngineFactory ?? createSceneEngine;
  const engine = engineFactory({
    canvas,
    reducedMotion: options.reducedMotion,
    autoStart: true,
    onHover: handleHover,
    onSelect: handleSelect,
  });

  const reducedMotion =
    engine.status === 'ready'
      ? engine.isReducedMotion()
      : Boolean(options.reducedMotion);
  root.dataset.reducedMotion = reducedMotion ? 'true' : 'false';

  const syncLayerContents = (): void => {
    constellationLayer.setGraph(graph);
    waterfallLayer.setScene(waterfallScene);
    constellationLayer.setColorMode(colorMode);
    waterfallLayer.setColorMode(colorMode);
    constellationLayer.applyFilterMask(activeMask);
    waterfallLayer.applyFilterMask(activeMask);

    if (engine.status === 'fallback') {
      canvas.hidden = true;
      fallbackEl.hidden = false;
      renderFallbackSummary(fallbackEl, doc, graph, engine.message);
    } else {
      canvas.hidden = false;
      fallbackEl.hidden = true;
    }
  };

  const buildPresetContext = (): CameraPresetContext =>
    mode === 'waterfall'
      ? {
          waterfallPoints: waterfallLayer.getWorldPoints(),
          waterfallBounds: waterfallLayer.getWorldBounds(),
          selectedCenter: lastSelectedCenter,
          selectedRadius: 12,
        }
      : {
          graph,
          selectedCenter: lastSelectedCenter,
          selectedRadius: 12,
        };

  const frameWaterfallOverview = (): void => {
    if (engine.status !== 'ready' || mode !== 'waterfall') return;
    engine.flyToPreset('overview', {
      waterfallPoints: waterfallLayer.getWorldPoints(),
      waterfallBounds: waterfallLayer.getWorldBounds(),
    });
  };

  const applyMode = (nextMode: Viz3dMode): void => {
    if (disposed) return;
    const performModeSwitch = (): void => {
      if (disposed) return;
      mode = nextMode;
      root.dataset.mode = mode;
      controlsBar.setMode(mode);
      if (engine.status === 'ready') {
        engine.setLayer(mode === 'constellation' ? constellationLayer : waterfallLayer);
        engine.setColorMode(colorMode);
        engine.applyFilterMask(activeMask);
        if (mode === 'waterfall') {
          frameWaterfallOverview();
        }
      }
      for (const child of Array.from(controlsBar.root.children ?? [])) {
        for (const btn of Array.from((child as HTMLElement).children ?? [])) {
          const el = btn as HTMLElement;
          if (
            el.classList?.contains('viz3d-mode-btn') &&
            el.dataset?.mode === mode &&
            typeof el.focus === 'function'
          ) {
            el.focus();
            return;
          }
        }
      }
    };

    if (nextMode === mode) {
      performModeSwitch();
      return;
    }
    runWithViewTransition(doc, performModeSwitch, reducedMotion);
  };

  const applyColorMode = (nextColorMode: ColorMode): void => {
    if (disposed) return;
    colorMode = nextColorMode;
    controlsBar.setColorMode(colorMode);
    constellationLayer.setColorMode(colorMode);
    waterfallLayer.setColorMode(colorMode);
    if (engine.status === 'ready') {
      engine.setColorMode(colorMode);
    }
  };

  const controlsBar = createControlsBar(controlsHost, {
    mode,
    colorMode,
    reducedMotion,
    doc,
    onModeChange: (nextMode) => applyMode(nextMode),
    onColorModeChange: (nextColor) => applyColorMode(nextColor),
    onCameraPreset: (preset) => {
      if (engine.status === 'ready') {
        engine.flyToPreset(preset, buildPresetContext());
      }
    },
    onPlaybackChange: (pb) => {
      if (engine.status === 'ready') {
        engine.setPlaybackState(pb);
      }
    },
  });

  const applyDisplayFilter = (filterExpr: string): void => {
    if (disposed) return;
    activeFilterExpr = filterExpr;
    const evaluated = evaluateAndComputeSceneMask(graph, packets, filterExpr, {
      asnResolver: options.asnResolver,
    });
    activeMask = evaluated.mask;
    constellationLayer.applyFilterMask(activeMask);

    const wfMask = computeWaterfallFilterMask(
      waterfallScene,
      evaluated.matchedPacketIndices,
      { forceActive: filterExpr.trim().length > 0 },
    );
    waterfallLayer.applyWaterfallFilterMask(wfMask);

    if (engine.status === 'ready') {
      engine.applyFilterMask(activeMask);
    }
  };

  syncLayerContents();
  if (engine.status === 'ready') {
    engine.setLayer(mode === 'constellation' ? constellationLayer : waterfallLayer);
    if (mode === 'waterfall') {
      frameWaterfallOverview();
    }
  }

  return {
    root,
    controlsBar,
    hoverHud,
    engine,
    setPackets: (nextPackets) => {
      if (disposed) return;
      packets = nextPackets;
      graph = buildConstellationLayout(packets, { asnResolver: options.asnResolver });
      waterfallScene = buildWaterfallLayout(packets);
      syncLayerContents();
      applyDisplayFilter(activeFilterExpr);
      if (mode === 'waterfall') {
        frameWaterfallOverview();
      }
    },
    applyDisplayFilter,
    setMode: applyMode,
    setColorMode: applyColorMode,
    getMode: () => mode,
    getGraph: () => graph,
    getWaterfallScene: () => waterfallScene,
    getActiveFilterMask: () => activeMask,
    isFallback: () => engine.status === 'fallback',
    dispose: () => {
      if (disposed) return;
      disposed = true;
      engine.dispose();
      constellationLayer.dispose();
      waterfallLayer.dispose();
      controlsBar.dispose();
      hoverHud.dispose();
      root.remove();
    },
  };
}
