import type { TlsPostureValue } from '../../filter/index.ts';

/** Direction of a reassembled stream turn within a session. */
export type StreamDirection = 'c2s' | 's2c';

/** Display encoding for reassembled stream payloads. */
export type StreamViewMode = 'ascii' | 'hex';

/** Single directional payload chunk within a reassembled TCP/TLS session. */
export interface StreamTurn {
  readonly direction: StreamDirection;
  readonly timestampSec?: number;
  readonly payload: Uint8Array;
}

/** TLS handshake and post-quantum posture metadata for a session. */
export interface SessionTlsMetadata {
  readonly version?: string;
  readonly posture?: TlsPostureValue;
  readonly pqcKeyExchange?: string;
  readonly cipherSuite?: string;
  readonly sni?: string;
  readonly alpn?: string;
  readonly ja4?: string;
}

/** Reassembled TCP/TLS session stream model displayed by {@link SessionStreamFollower}. */
export interface SessionStreamData {
  readonly sessionId: string;
  readonly clientEndpoint: string;
  readonly serverEndpoint: string;
  readonly protocol: string;
  readonly tls?: SessionTlsMetadata;
  readonly turns: readonly StreamTurn[];
}

/** Configuration options for {@link createSessionStreamFollower}. */
export interface SessionStreamFollowerOptions {
  readonly session?: SessionStreamData | null;
  readonly viewMode?: StreamViewMode;
  readonly doc?: Document;
  readonly onFollowSession?: (filterExpr: string, sessionId: string) => void;
  readonly onViewModeChange?: (mode: StreamViewMode) => void;
}

/** Imperative handle returned by {@link createSessionStreamFollower}. */
export interface SessionStreamFollowerHandle {
  readonly root: HTMLElement;
  setSession(session: SessionStreamData | null): void;
  setViewMode(mode: StreamViewMode): void;
  getViewMode(): StreamViewMode;
  getSession(): SessionStreamData | null;
  dispose(): void;
}

function escapeFilterString(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

/** Builds a valid `web/src/filter/` query matching a session identifier. */
export function buildSessionFilterExpr(sessionId: string): string {
  return `session == "${escapeFilterString(sessionId)}"`;
}

/** Formats raw stream bytes as printable ASCII with `.` for control/binary bytes. */
export function formatStreamAscii(bytes: Uint8Array): string {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i]!;
    if (b === 0x0a || b === 0x0d || b === 0x09 || (b >= 0x20 && b <= 0x7e)) {
      out += String.fromCharCode(b);
    } else {
      out += '.';
    }
  }
  return out;
}

/** Formats raw stream bytes into a 16-byte-per-line hex + ASCII dump. */
export function formatStreamHex(bytes: Uint8Array): string {
  if (bytes.length === 0) {
    return '';
  }

  const lines: string[] = [];
  for (let offset = 0; offset < bytes.length; offset += 16) {
    const end = Math.min(bytes.length, offset + 16);
    const hexParts: string[] = [];
    let ascii = '';

    for (let i = 0; i < 16; i++) {
      if (offset + i < end) {
        const b = bytes[offset + i]!;
        hexParts.push(b.toString(16).padStart(2, '0'));
        ascii += b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.';
      } else {
        hexParts.push('  ');
      }
    }

    const addr = offset.toString(16).padStart(8, '0');
    lines.push(`${addr}  ${hexParts.join(' ')}  |${ascii}|`);
  }
  return lines.join('\n');
}

/**
 * Creates the reassembled TCP/TLS session stream follower panel with ASCII/Hex
 * toggle, TLS handshake/PQC metadata summary, and "Follow Session" filter action.
 */
export function createSessionStreamFollower(
  container: HTMLElement,
  options: SessionStreamFollowerOptions = {},
): SessionStreamFollowerHandle {
  const doc = options.doc ?? document;
  let disposed = false;
  let currentSession: SessionStreamData | null = options.session ?? null;
  let viewMode: StreamViewMode = options.viewMode ?? 'ascii';

  const root = doc.createElement('section');
  root.className = 'stream-follower';
  root.setAttribute('aria-label', 'Session stream follower');

  const header = doc.createElement('div');
  header.className = 'stream-header';

  const titleGroup = doc.createElement('div');
  titleGroup.className = 'stream-title-group';

  const titleEl = doc.createElement('h3');
  titleEl.className = 'stream-title';
  titleEl.textContent = 'Session Stream';

  const endpointsEl = doc.createElement('span');
  endpointsEl.className = 'stream-endpoints';

  titleGroup.append(titleEl, endpointsEl);

  const controls = doc.createElement('div');
  controls.className = 'stream-controls';

  const asciiBtn = doc.createElement('button');
  asciiBtn.type = 'button';
  asciiBtn.className = 'stream-mode-btn';
  asciiBtn.textContent = 'ASCII';

  const hexBtn = doc.createElement('button');
  hexBtn.type = 'button';
  hexBtn.className = 'stream-mode-btn';
  hexBtn.textContent = 'Hex';

  const followBtn = doc.createElement('button');
  followBtn.type = 'button';
  followBtn.className = 'stream-follow-btn';
  followBtn.textContent = 'Follow Session';

  controls.append(asciiBtn, hexBtn, followBtn);
  header.append(titleGroup, controls);

  const tlsMetaEl = doc.createElement('dl');
  tlsMetaEl.className = 'stream-tls-meta';

  const turnsEl = doc.createElement('div');
  turnsEl.className = 'stream-turns';

  root.append(header, tlsMetaEl, turnsEl);
  container.append(root);

  const appendMetaItem = (label: string, value: string): void => {
    const item = doc.createElement('div');
    item.className = 'stream-meta-item';

    const dt = doc.createElement('dt');
    dt.className = 'stream-meta-label';
    dt.textContent = label;

    const dd = doc.createElement('dd');
    dd.className = 'stream-meta-value';
    dd.textContent = value;

    item.append(dt, dd);
    tlsMetaEl.append(item);
  };

  const render = (): void => {
    asciiBtn.classList.toggle('stream-mode-btn--active', viewMode === 'ascii');
    hexBtn.classList.toggle('stream-mode-btn--active', viewMode === 'hex');
    asciiBtn.setAttribute('aria-pressed', String(viewMode === 'ascii'));
    hexBtn.setAttribute('aria-pressed', String(viewMode === 'hex'));

    if (!currentSession) {
      endpointsEl.textContent = 'No session selected';
      followBtn.disabled = true;
      tlsMetaEl.hidden = true;
      tlsMetaEl.replaceChildren();

      const empty = doc.createElement('p');
      empty.className = 'stream-empty';
      empty.textContent = 'Select a packet or session to follow its stream.';
      turnsEl.replaceChildren(empty);
      return;
    }

    followBtn.disabled = false;
    endpointsEl.textContent = `${currentSession.sessionId} · ${currentSession.clientEndpoint} ↔ ${currentSession.serverEndpoint} (${currentSession.protocol})`;

    tlsMetaEl.replaceChildren();
    if (currentSession.tls) {
      tlsMetaEl.hidden = false;
      const { tls } = currentSession;
      if (tls.version) appendMetaItem('TLS Version', tls.version);
      if (tls.posture) appendMetaItem('PQC Posture', tls.posture);
      if (tls.pqcKeyExchange) appendMetaItem('Key Exchange', tls.pqcKeyExchange);
      if (tls.cipherSuite) appendMetaItem('Cipher Suite', tls.cipherSuite);
      if (tls.sni) appendMetaItem('SNI', tls.sni);
      if (tls.alpn) appendMetaItem('ALPN', tls.alpn);
      if (tls.ja4) appendMetaItem('JA4', tls.ja4);
    } else {
      tlsMetaEl.hidden = true;
    }

    if (currentSession.turns.length === 0) {
      const empty = doc.createElement('p');
      empty.className = 'stream-empty';
      empty.textContent = 'No reassembled payload bytes for this session.';
      turnsEl.replaceChildren(empty);
      return;
    }

    const turnNodes: HTMLElement[] = [];
    for (const turn of currentSession.turns) {
      const card = doc.createElement('article');
      card.className = `stream-turn stream-turn--${turn.direction}`;

      const turnHeader = doc.createElement('div');
      turnHeader.className = 'stream-turn-header';

      const dirBadge = doc.createElement('span');
      dirBadge.className = 'stream-turn-dir';
      dirBadge.textContent =
        turn.direction === 'c2s' ? 'Client → Server' : 'Server → Client';

      const metaSpan = doc.createElement('span');
      metaSpan.className = 'stream-turn-meta';
      const tsPart =
        turn.timestampSec !== undefined ? `${turn.timestampSec.toFixed(6)}s · ` : '';
      metaSpan.textContent = `${tsPart}${turn.payload.length} bytes`;

      turnHeader.append(dirBadge, metaSpan);

      const pre = doc.createElement('pre');
      pre.className = 'stream-turn-payload';
      pre.textContent =
        viewMode === 'ascii'
          ? formatStreamAscii(turn.payload)
          : formatStreamHex(turn.payload);

      card.append(turnHeader, pre);
      turnNodes.push(card);
    }
    turnsEl.replaceChildren(...turnNodes);
  };

  const setViewMode = (mode: StreamViewMode): void => {
    if (disposed || viewMode === mode) {
      return;
    }
    viewMode = mode;
    render();
    options.onViewModeChange?.(mode);
  };

  const onAsciiClick = (): void => setViewMode('ascii');
  const onHexClick = (): void => setViewMode('hex');
  const onFollowClick = (): void => {
    if (!disposed && currentSession) {
      options.onFollowSession?.(
        buildSessionFilterExpr(currentSession.sessionId),
        currentSession.sessionId,
      );
    }
  };

  asciiBtn.addEventListener('click', onAsciiClick);
  hexBtn.addEventListener('click', onHexClick);
  followBtn.addEventListener('click', onFollowClick);

  render();

  return {
    root,
    setSession: (session: SessionStreamData | null) => {
      if (disposed) {
        return;
      }
      currentSession = session;
      render();
    },
    setViewMode,
    getViewMode: () => viewMode,
    getSession: () => currentSession,
    dispose: () => {
      if (disposed) {
        return;
      }
      disposed = true;
      asciiBtn.removeEventListener('click', onAsciiClick);
      hexBtn.removeEventListener('click', onHexClick);
      followBtn.removeEventListener('click', onFollowClick);
      root.remove();
    },
  };
}
