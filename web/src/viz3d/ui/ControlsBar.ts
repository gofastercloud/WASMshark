import type { CameraPreset, ColorMode, Viz3dMode } from '../model/types.ts';

/** Playback state exposed by {@link ControlsBarHandle}. */
export interface ControlsPlaybackState {
  readonly playing: boolean;
  readonly speed: number;
  readonly timeCursor: number;
}

/** Configuration options for {@link createControlsBar}. */
export interface ControlsBarOptions {
  readonly mode?: Viz3dMode;
  readonly colorMode?: ColorMode;
  readonly playing?: boolean;
  readonly speed?: number;
  readonly timeCursor?: number;
  readonly reducedMotion?: boolean;
  readonly doc?: Document;
  readonly onModeChange?: (mode: Viz3dMode) => void;
  readonly onColorModeChange?: (colorMode: ColorMode) => void;
  readonly onCameraPreset?: (preset: CameraPreset) => void;
  readonly onPlaybackChange?: (state: ControlsPlaybackState) => void;
}

/** Imperative handle for the 3D viewport controls bar. */
export interface ControlsBarHandle {
  readonly root: HTMLElement;
  getState(): {
    readonly mode: Viz3dMode;
    readonly colorMode: ColorMode;
    readonly playback: ControlsPlaybackState;
    readonly reducedMotion: boolean;
  };
  setMode(mode: Viz3dMode): void;
  setColorMode(colorMode: ColorMode): void;
  setPlayback(next: Partial<ControlsPlaybackState>): void;
  setReducedMotion(reduced: boolean): void;
  dispose(): void;
}

const SPEED_OPTIONS: readonly number[] = [0.25, 0.5, 1, 2, 4];

const CAMERA_PRESETS: ReadonlyArray<{
  readonly id: CameraPreset;
  readonly label: string;
}> = [
  { id: 'overview', label: 'Overview' },
  { id: 'pqc_audit', label: 'PQC Audit' },
  { id: 'anomaly_focus', label: 'Anomaly Focus' },
  { id: 'selected_flow', label: 'Selected Flow' },
];

function detectReducedMotion(explicit?: boolean): boolean {
  if (explicit !== undefined) return explicit;
  if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  }
  return false;
}

/**
 * Creates the 3D visualization controls bar with mode switcher (Constellation /
 * Time-Strata Waterfall), colour-mode toggle (PQC Posture / Protocol), camera
 * fly-to preset buttons, and playback scrubber.
 */
export function createControlsBar(
  container: HTMLElement,
  options: ControlsBarOptions = {},
): ControlsBarHandle {
  const doc = options.doc ?? document;
  let disposed = false;

  let mode: Viz3dMode = options.mode ?? 'constellation';
  let colorMode: ColorMode = options.colorMode ?? 'pqc';
  let playback: ControlsPlaybackState = {
    playing: options.playing ?? true,
    speed: options.speed ?? 1,
    timeCursor: Math.min(1, Math.max(0, options.timeCursor ?? 0)),
  };
  let reducedMotion = detectReducedMotion(options.reducedMotion);

  const cleanups: Array<() => void> = [];
  const listen = (
    el: HTMLElement,
    type: string,
    handler: (evt: Event) => void,
  ): void => {
    el.addEventListener(type, handler);
    cleanups.push(() => el.removeEventListener(type, handler));
  };

  const root = doc.createElement('div');
  root.className = 'viz3d-controls-bar';
  root.setAttribute('role', 'toolbar');
  root.setAttribute('aria-label', '3D Visualization Controls');

  // Mode switcher
  const modeGroup = doc.createElement('div');
  modeGroup.className = 'viz3d-control-group viz3d-mode-group';

  const constellationBtn = doc.createElement('button');
  constellationBtn.type = 'button';
  constellationBtn.className = 'viz3d-btn viz3d-mode-btn';
  constellationBtn.dataset.mode = 'constellation';
  constellationBtn.textContent = 'Constellation';

  const waterfallBtn = doc.createElement('button');
  waterfallBtn.type = 'button';
  waterfallBtn.className = 'viz3d-btn viz3d-mode-btn';
  waterfallBtn.dataset.mode = 'waterfall';
  waterfallBtn.textContent = 'Time-Strata Waterfall';

  modeGroup.append(constellationBtn, waterfallBtn);

  // Colour-mode toggle
  const colorGroup = doc.createElement('div');
  colorGroup.className = 'viz3d-control-group viz3d-color-group';

  const pqcColorBtn = doc.createElement('button');
  pqcColorBtn.type = 'button';
  pqcColorBtn.className = 'viz3d-btn viz3d-color-btn';
  pqcColorBtn.dataset.colorMode = 'pqc';
  pqcColorBtn.textContent = 'PQC Posture';

  const protoColorBtn = doc.createElement('button');
  protoColorBtn.type = 'button';
  protoColorBtn.className = 'viz3d-btn viz3d-color-btn';
  protoColorBtn.dataset.colorMode = 'protocol';
  protoColorBtn.textContent = 'Protocol';

  colorGroup.append(pqcColorBtn, protoColorBtn);

  // Camera presets
  const presetGroup = doc.createElement('div');
  presetGroup.className = 'viz3d-control-group viz3d-preset-group';
  const presetButtons: HTMLButtonElement[] = [];
  for (const preset of CAMERA_PRESETS) {
    const btn = doc.createElement('button');
    btn.type = 'button';
    btn.className = 'viz3d-btn viz3d-preset-btn';
    btn.dataset.preset = preset.id;
    btn.textContent = preset.label;
    listen(btn, 'click', () => {
      if (!disposed) {
        options.onCameraPreset?.(preset.id);
      }
    });
    presetButtons.push(btn);
    presetGroup.append(btn);
  }

  // Playback scrubber
  const playbackGroup = doc.createElement('div');
  playbackGroup.className = 'viz3d-control-group viz3d-playback-group';

  const playPauseBtn = doc.createElement('button');
  playPauseBtn.type = 'button';
  playPauseBtn.className = 'viz3d-btn viz3d-play-btn';

  const speedSelect = doc.createElement('select');
  speedSelect.className = 'viz3d-speed-select';
  speedSelect.setAttribute('aria-label', 'Playback speed');
  for (const spd of SPEED_OPTIONS) {
    const opt = doc.createElement('option');
    opt.value = String(spd);
    opt.textContent = `${spd}x`;
    speedSelect.append(opt);
  }

  const scrubInput = doc.createElement('input');
  scrubInput.type = 'range';
  scrubInput.className = 'viz3d-scrub-input';
  scrubInput.setAttribute('aria-label', 'Timeline scrub');
  scrubInput.setAttribute('min', '0');
  scrubInput.setAttribute('max', '1');
  scrubInput.setAttribute('step', '0.01');

  const scrubReadout = doc.createElement('span');
  scrubReadout.className = 'viz3d-scrub-readout';

  playbackGroup.append(playPauseBtn, speedSelect, scrubInput, scrubReadout);
  root.append(modeGroup, colorGroup, presetGroup, playbackGroup);
  container.replaceChildren(root);

  const syncDom = (): void => {
    root.dataset.reducedMotion = reducedMotion ? 'true' : 'false';
    root.dataset.mode = mode;
    root.dataset.colorMode = colorMode;

    constellationBtn.setAttribute('aria-pressed', mode === 'constellation' ? 'true' : 'false');
    constellationBtn.classList.toggle('is-active', mode === 'constellation');
    waterfallBtn.setAttribute('aria-pressed', mode === 'waterfall' ? 'true' : 'false');
    waterfallBtn.classList.toggle('is-active', mode === 'waterfall');

    pqcColorBtn.setAttribute('aria-pressed', colorMode === 'pqc' ? 'true' : 'false');
    pqcColorBtn.classList.toggle('is-active', colorMode === 'pqc');
    protoColorBtn.setAttribute('aria-pressed', colorMode === 'protocol' ? 'true' : 'false');
    protoColorBtn.classList.toggle('is-active', colorMode === 'protocol');

    playPauseBtn.textContent = playback.playing ? 'Pause' : 'Play';
    playPauseBtn.setAttribute('aria-pressed', playback.playing ? 'true' : 'false');
    speedSelect.value = String(playback.speed);
    scrubInput.value = playback.timeCursor.toFixed(2);
    scrubReadout.textContent = `${Math.round(playback.timeCursor * 100)}%`;

    for (const btn of presetButtons) {
      btn.dataset.reducedMotion = reducedMotion ? 'true' : 'false';
    }
  };

  listen(constellationBtn, 'click', () => {
    if (disposed || mode === 'constellation') return;
    mode = 'constellation';
    syncDom();
    options.onModeChange?.(mode);
  });

  listen(waterfallBtn, 'click', () => {
    if (disposed || mode === 'waterfall') return;
    mode = 'waterfall';
    syncDom();
    options.onModeChange?.(mode);
  });

  listen(pqcColorBtn, 'click', () => {
    if (disposed || colorMode === 'pqc') return;
    colorMode = 'pqc';
    syncDom();
    options.onColorModeChange?.(colorMode);
  });

  listen(protoColorBtn, 'click', () => {
    if (disposed || colorMode === 'protocol') return;
    colorMode = 'protocol';
    syncDom();
    options.onColorModeChange?.(colorMode);
  });

  listen(playPauseBtn, 'click', () => {
    if (disposed) return;
    playback = { ...playback, playing: !playback.playing };
    syncDom();
    options.onPlaybackChange?.(playback);
  });

  listen(speedSelect, 'change', () => {
    if (disposed) return;
    const parsed = Number(speedSelect.value);
    if (Number.isFinite(parsed) && parsed > 0) {
      playback = { ...playback, speed: parsed };
      syncDom();
      options.onPlaybackChange?.(playback);
    }
  });

  listen(scrubInput, 'input', () => {
    if (disposed) return;
    const parsed = Number(scrubInput.value);
    if (Number.isFinite(parsed)) {
      playback = {
        ...playback,
        timeCursor: Math.min(1, Math.max(0, parsed)),
      };
      syncDom();
      options.onPlaybackChange?.(playback);
    }
  });

  syncDom();

  return {
    root,
    getState: () => ({ mode, colorMode, playback, reducedMotion }),
    setMode: (nextMode) => {
      if (disposed || mode === nextMode) return;
      mode = nextMode;
      syncDom();
    },
    setColorMode: (nextColorMode) => {
      if (disposed || colorMode === nextColorMode) return;
      colorMode = nextColorMode;
      syncDom();
    },
    setPlayback: (next) => {
      if (disposed) return;
      playback = {
        playing: next.playing ?? playback.playing,
        speed: next.speed ?? playback.speed,
        timeCursor:
          next.timeCursor !== undefined
            ? Math.min(1, Math.max(0, next.timeCursor))
            : playback.timeCursor,
      };
      syncDom();
    },
    setReducedMotion: (reduced) => {
      if (disposed) return;
      reducedMotion = reduced;
      syncDom();
    },
    dispose: () => {
      if (disposed) return;
      disposed = true;
      for (const cleanup of cleanups) cleanup();
      cleanups.length = 0;
      root.remove();
    },
  };
}
