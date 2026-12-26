import type { TlsPostureValue } from '../../filter/index.ts';

/** Session-level TLS & PQC posture record aggregated by {@link PqcPostureBar}. */
export interface PostureSessionRecord {
  readonly sessionId: string;
  readonly tlsPosture: TlsPostureValue;
  readonly ja4?: string;
  readonly sni?: string;
  readonly tlsVersion?: string;
}

/** Ranked JA4 fingerprint count entry. */
export interface Ja4Count {
  readonly ja4: string;
  readonly count: number;
}

/** Aggregated TLS & PQC security posture metrics across active/filtered sessions. */
export interface PostureSummary {
  readonly totalSessions: number;
  readonly pqcProtectedCount: number;
  readonly classicalExposedCount: number;
  readonly unknownCount: number;
  readonly pqcProtectedPct: number;
  readonly classicalExposedPct: number;
  readonly topJa4: readonly Ja4Count[];
}

/** Configuration options for {@link createPqcPostureBar}. */
export interface PqcPostureBarOptions {
  readonly sessions?: readonly PostureSessionRecord[];
  readonly maxTopJa4?: number;
  readonly doc?: Document;
  readonly onFilterSelect?: (filterExpr: string) => void;
}

/** Imperative handle returned by {@link createPqcPostureBar}. */
export interface PqcPostureBarHandle {
  readonly root: HTMLElement;
  setSessions(sessions: readonly PostureSessionRecord[]): void;
  getSummary(): PostureSummary;
  dispose(): void;
}

const DEFAULT_MAX_TOP_JA4 = 5;

export const PQC_PROTECTED_FILTER = 'tls.posture == pqc || tls.posture == hybrid';
export const CLASSICAL_EXPOSED_FILTER =
  'tls.posture == classical || tls.posture == legacy';

function escapeFilterString(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

/** Builds a valid `web/src/filter/` query matching a JA4 fingerprint. */
export function buildJa4FilterExpr(ja4: string): string {
  return `tls.ja4 == "${escapeFilterString(ja4)}"`;
}

/**
 * Aggregates unique TLS sessions into PQC_PROTECTED vs CLASSICAL_HNDL_EXPOSED
 * counts, percentages, and top JA4 fingerprints.
 */
export function computePostureSummary(
  sessions: readonly PostureSessionRecord[],
  maxTopJa4: number = DEFAULT_MAX_TOP_JA4,
): PostureSummary {
  const bySession = new Map<string, PostureSessionRecord>();
  for (const session of sessions) {
    if (!session.sessionId) {
      continue;
    }
    bySession.set(session.sessionId, session);
  }

  let pqcProtectedCount = 0;
  let classicalExposedCount = 0;
  let unknownCount = 0;
  const ja4Counts = new Map<string, number>();

  for (const session of bySession.values()) {
    if (session.tlsPosture === 'pqc' || session.tlsPosture === 'hybrid') {
      pqcProtectedCount += 1;
    } else if (
      session.tlsPosture === 'classical' ||
      session.tlsPosture === 'legacy'
    ) {
      classicalExposedCount += 1;
    } else {
      unknownCount += 1;
    }

    if (session.ja4 && session.ja4.length > 0) {
      ja4Counts.set(session.ja4, (ja4Counts.get(session.ja4) ?? 0) + 1);
    }
  }

  const totalSessions = bySession.size;
  const pqcProtectedPct =
    totalSessions > 0 ? Math.round((pqcProtectedCount / totalSessions) * 100) : 0;
  const classicalExposedPct =
    totalSessions > 0
      ? Math.round((classicalExposedCount / totalSessions) * 100)
      : 0;

  const limit = Math.max(0, Math.floor(maxTopJa4));
  const topJa4 = Array.from(ja4Counts.entries())
    .map(([ja4, count]) => ({ ja4, count }))
    .sort((a, b) => b.count - a.count || a.ja4.localeCompare(b.ja4))
    .slice(0, limit);

  return {
    totalSessions,
    pqcProtectedCount,
    classicalExposedCount,
    unknownCount,
    pqcProtectedPct,
    classicalExposedPct,
    topJa4,
  };
}

/**
 * Creates the TLS & PQC security posture summary bar with clickable posture
 * alert badges and top JA4 fingerprint filter chips.
 */
export function createPqcPostureBar(
  container: HTMLElement,
  options: PqcPostureBarOptions = {},
): PqcPostureBarHandle {
  const doc = options.doc ?? document;
  const maxTopJa4 = options.maxTopJa4 ?? DEFAULT_MAX_TOP_JA4;
  let disposed = false;
  let summary = computePostureSummary(options.sessions ?? [], maxTopJa4);

  const root = doc.createElement('section');
  root.className = 'posture-bar';
  root.setAttribute('aria-label', 'TLS and PQC security posture');

  const metricsRow = doc.createElement('div');
  metricsRow.className = 'posture-metrics';

  const titleEl = doc.createElement('span');
  titleEl.className = 'posture-title';
  titleEl.textContent = 'TLS / PQC Posture';

  const totalEl = doc.createElement('span');
  totalEl.className = 'posture-total';

  const pqcBadge = doc.createElement('button');
  pqcBadge.type = 'button';
  pqcBadge.className = 'posture-badge posture-badge--pqc';
  pqcBadge.dataset['postureFilter'] = PQC_PROTECTED_FILTER;

  const classicalBadge = doc.createElement('button');
  classicalBadge.type = 'button';
  classicalBadge.className = 'posture-badge posture-badge--exposed';
  classicalBadge.dataset['postureFilter'] = CLASSICAL_EXPOSED_FILTER;

  const meterTrack = doc.createElement('div');
  meterTrack.className = 'posture-meter-track';

  const meterPqc = doc.createElement('div');
  meterPqc.className = 'posture-meter-fill posture-meter-fill--pqc';

  const meterExposed = doc.createElement('div');
  meterExposed.className = 'posture-meter-fill posture-meter-fill--exposed';

  meterTrack.append(meterPqc, meterExposed);
  metricsRow.append(titleEl, totalEl, pqcBadge, classicalBadge, meterTrack);

  const ja4Row = doc.createElement('div');
  ja4Row.className = 'posture-ja4-row';

  const ja4Label = doc.createElement('span');
  ja4Label.className = 'posture-ja4-label';
  ja4Label.textContent = 'Top JA4:';

  const ja4List = doc.createElement('div');
  ja4List.className = 'posture-ja4-list';

  ja4Row.append(ja4Label, ja4List);
  root.append(metricsRow, ja4Row);
  container.append(root);

  const emitFilter = (expr: string): void => {
    if (!disposed) {
      options.onFilterSelect?.(expr);
    }
  };

  const onPqcClick = (): void => emitFilter(PQC_PROTECTED_FILTER);
  const onClassicalClick = (): void => emitFilter(CLASSICAL_EXPOSED_FILTER);

  pqcBadge.addEventListener('click', onPqcClick);
  classicalBadge.addEventListener('click', onClassicalClick);

  const render = (): void => {
    totalEl.textContent = `${summary.totalSessions} TLS session${summary.totalSessions === 1 ? '' : 's'}`;
    pqcBadge.textContent = `PQC_PROTECTED ${summary.pqcProtectedPct}% (${summary.pqcProtectedCount})`;
    classicalBadge.textContent = `CLASSICAL_HNDL_EXPOSED ${summary.classicalExposedPct}% (${summary.classicalExposedCount})`;

    if (summary.classicalExposedCount > 0) {
      classicalBadge.classList.add('posture-badge--alert');
    } else {
      classicalBadge.classList.remove('posture-badge--alert');
    }

    meterPqc.style.width = `${summary.pqcProtectedPct}%`;
    meterExposed.style.width = `${summary.classicalExposedPct}%`;

    const chips: HTMLElement[] = [];
    if (summary.topJa4.length === 0) {
      const empty = doc.createElement('span');
      empty.className = 'posture-ja4-empty';
      empty.textContent = 'No JA4 fingerprints in active view';
      chips.push(empty);
    } else {
      for (const entry of summary.topJa4) {
        const chip = doc.createElement('button');
        chip.type = 'button';
        chip.className = 'posture-ja4-chip';
        chip.textContent = `${entry.ja4} (${entry.count})`;
        chip.title = `Filter tls.ja4 == "${entry.ja4}"`;
        chip.dataset['ja4'] = entry.ja4;
        chip.addEventListener('click', () => {
          emitFilter(buildJa4FilterExpr(entry.ja4));
        });
        chips.push(chip);
      }
    }
    ja4List.replaceChildren(...chips);
  };

  render();

  return {
    root,
    setSessions: (sessions: readonly PostureSessionRecord[]) => {
      if (disposed) {
        return;
      }
      summary = computePostureSummary(sessions, maxTopJa4);
      render();
    },
    getSummary: () => summary,
    dispose: () => {
      if (disposed) {
        return;
      }
      disposed = true;
      pqcBadge.removeEventListener('click', onPqcClick);
      classicalBadge.removeEventListener('click', onClassicalClick);
      root.remove();
    },
  };
}
