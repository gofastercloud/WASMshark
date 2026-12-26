import { getPostureColor } from '../model/colors.ts';
import type { HoverTargetInfo } from '../model/types.ts';

/** Configuration options for {@link createHoverHud}. */
export interface HoverHudOptions {
  readonly doc?: Document;
}

/** Imperative handle for the raycast-driven 3D Hover HUD. */
export interface HoverHudHandle {
  readonly root: HTMLElement;
  setTarget(
    info: HoverTargetInfo | null,
    pointer?: { readonly x: number; readonly y: number },
  ): void;
  getTarget(): HoverTargetInfo | null;
  dispose(): void;
}

function formatByteCount(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatIpLine(info: HoverTargetInfo): string {
  if (info.ip) return info.ip;
  if (info.srcIp && info.dstIp) return `${info.srcIp} → ${info.dstIp}`;
  return info.id;
}

/**
 * Creates a raycast-driven Hover HUD displaying IP, ASN/Org, packet/byte totals,
 * active protocols, JA4 fingerprint, and PQC posture badge.
 */
export function createHoverHud(
  container: HTMLElement,
  options: HoverHudOptions = {},
): HoverHudHandle {
  const doc = options.doc ?? document;
  let disposed = false;
  let currentTarget: HoverTargetInfo | null = null;

  const root = doc.createElement('aside');
  root.className = 'viz3d-hover-hud';
  root.setAttribute('role', 'status');
  root.setAttribute('aria-live', 'polite');
  root.hidden = true;

  const headerRow = doc.createElement('div');
  headerRow.className = 'viz3d-hud-header';

  const ipEl = doc.createElement('strong');
  ipEl.className = 'viz3d-hud-ip';

  const badgeEl = doc.createElement('span');
  badgeEl.className = 'viz3d-hud-pqc-badge';

  headerRow.append(ipEl, badgeEl);

  const asnEl = doc.createElement('div');
  asnEl.className = 'viz3d-hud-asn';

  const statsEl = doc.createElement('div');
  statsEl.className = 'viz3d-hud-stats';

  const protocolsEl = doc.createElement('div');
  protocolsEl.className = 'viz3d-hud-protocols';

  const ja4El = doc.createElement('div');
  ja4El.className = 'viz3d-hud-ja4';

  root.append(headerRow, asnEl, statsEl, protocolsEl, ja4El);
  container.replaceChildren(root);

  const render = (
    info: HoverTargetInfo | null,
    pointer?: { readonly x: number; readonly y: number },
  ): void => {
    currentTarget = info;
    if (!info) {
      root.hidden = true;
      return;
    }

    root.hidden = false;
    root.dataset.kind = info.kind;
    root.dataset.posture = info.pqcBadge;
    root.dataset.anomaly = info.hasAnomaly ? 'true' : 'false';

    if (pointer) {
      root.style.left = `${Math.round(pointer.x + 14)}px`;
      root.style.top = `${Math.round(pointer.y + 14)}px`;
    }

    const postureSpec = getPostureColor(info.pqcBadge, info.hasAnomaly);
    ipEl.textContent = formatIpLine(info);
    badgeEl.textContent = info.hasAnomaly
      ? `${postureSpec.label} • Anomaly`
      : postureSpec.label;
    badgeEl.dataset.posture = info.pqcBadge;

    const asnLabel = info.asn ? `${info.asn} — ${info.org}` : info.org || 'Unknown ASN';
    asnEl.textContent = `ASN/Org: ${asnLabel}`;

    statsEl.textContent = `Totals: ${info.packetCount} pkts (${formatByteCount(info.byteCount)})`;

    const protos =
      info.activeProtocols.length > 0 ? info.activeProtocols.join(', ') : '—';
    protocolsEl.textContent = `Protocols: ${protos}`;

    const ja4List = info.ja4.length > 0 ? info.ja4.join(', ') : '—';
    ja4El.textContent = `JA4: ${ja4List}`;
  };

  return {
    root,
    setTarget: (info, pointer) => {
      if (!disposed) {
        render(info, pointer);
      }
    },
    getTarget: () => currentTarget,
    dispose: () => {
      if (disposed) return;
      disposed = true;
      currentTarget = null;
      root.remove();
    },
  };
}
