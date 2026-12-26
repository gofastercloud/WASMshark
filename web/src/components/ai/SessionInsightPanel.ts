import {
  buildSessionSummary,
  classifySessionHeuristic,
  type InsightSource,
  type SessionInsight,
  type SessionSummary,
  type SessionSummaryInput,
} from '../../ai/classifier/index.ts';
import type { LocalAiClient } from '../../ai/runtime/index.ts';

/** Configuration options for {@link createSessionInsightPanel}. */
export interface SessionInsightPanelOptions {
  readonly client?: LocalAiClient;
  readonly doc?: Document;
  readonly initialSession?: SessionSummary | SessionSummaryInput | null;
  readonly initialInsight?: SessionInsight | null;
  readonly onApplyFilter?: (filterExpr: string) => void;
  readonly onInsightChange?: (insight: SessionInsight | null) => void;
}

/** Imperative handle returned by {@link createSessionInsightPanel}. */
export interface SessionInsightPanelHandle {
  readonly root: HTMLElement;
  setSession(
    session: SessionSummary | SessionSummaryInput | null,
  ): Promise<SessionInsight | null>;
  setInsight(insight: SessionInsight | null): void;
  getInsight(): SessionInsight | null;
  dispose(): void;
}

/** Formats an {@link InsightSource} into a user-facing provenance badge label. */
export function formatInsightSourceLabel(source: InsightSource): string {
  switch (source) {
    case 'heuristic':
      return 'Deterministic Heuristic';
    case 'local-llm-webgpu':
      return 'On-Device LLM (WebGPU)';
    case 'local-llm-wasm':
      return 'On-Device LLM (WASM)';
  }
}

function isSessionSummary(
  value: SessionSummary | SessionSummaryInput,
): value is SessionSummary {
  return (
    'sessionId' in value &&
    typeof value.sessionId === 'string' &&
    'protocol' in value &&
    typeof value.protocol === 'string' &&
    'packetCount' in value &&
    typeof value.packetCount === 'number' &&
    'byteCount' in value &&
    typeof value.byteCount === 'number' &&
    'hasRetransmit' in value &&
    typeof value.hasRetransmit === 'boolean' &&
    'hasReset' in value &&
    typeof value.hasReset === 'boolean' &&
    'anomalyFlags' in value &&
    Array.isArray(value.anomalyFlags)
  );
}

/**
 * Creates a session insight explainer panel displaying category, provenance
 * badge (`Deterministic Heuristic` vs `On-Device LLM (WebGPU)` / `On-Device LLM (WASM)`), 2-sentence
 * plain-English explanation, and a clickable one-click filter chip.
 */
export function createSessionInsightPanel(
  container: HTMLElement,
  options: SessionInsightPanelOptions = {},
): SessionInsightPanelHandle {
  const doc = options.doc ?? document;
  const { client } = options;
  let disposed = false;
  let requestSeq = 0;
  let isUpgrading = false;
  let currentSummary: SessionSummary | null = null;
  let currentInsight: SessionInsight | null = options.initialInsight ?? null;

  const root = doc.createElement('section');
  root.className = 'ai-insight-panel';
  root.setAttribute('aria-label', 'Session security insight');

  const emptyEl = doc.createElement('p');
  emptyEl.className = 'ai-insight-empty';
  emptyEl.textContent =
    'Select a session to view its classification and plain-English explanation.';

  const bodyEl = doc.createElement('div');
  bodyEl.className = 'ai-insight-body';

  const headerRow = doc.createElement('div');
  headerRow.className = 'ai-insight-header';

  const categoryTag = doc.createElement('span');
  categoryTag.className = 'ai-insight-category';

  const provenanceBadge = doc.createElement('span');
  provenanceBadge.className = 'ai-provenance-badge';

  headerRow.append(categoryTag, provenanceBadge);

  const explanationEl = doc.createElement('p');
  explanationEl.className = 'ai-insight-explanation';

  const actionsRow = doc.createElement('div');
  actionsRow.className = 'ai-insight-actions';

  const filterChipBtn = doc.createElement('button');
  filterChipBtn.type = 'button';
  filterChipBtn.className = 'ai-filter-chip';

  actionsRow.append(filterChipBtn);
  bodyEl.append(headerRow, explanationEl, actionsRow);
  root.append(emptyEl, bodyEl);
  container.append(root);

  const render = (insight: SessionInsight | null): void => {
    if (!insight) {
      emptyEl.hidden = false;
      bodyEl.hidden = true;
      categoryTag.textContent = '';
      provenanceBadge.textContent = '';
      provenanceBadge.className = 'ai-provenance-badge';
      delete provenanceBadge.dataset.source;
      explanationEl.textContent = '';
      filterChipBtn.textContent = '';
      delete filterChipBtn.dataset.filterExpr;
      return;
    }

    emptyEl.hidden = true;
    bodyEl.hidden = false;

    categoryTag.textContent = insight.category;
    provenanceBadge.textContent = formatInsightSourceLabel(insight.source);
    provenanceBadge.dataset.source = insight.source;
    provenanceBadge.className = `ai-provenance-badge ai-provenance-badge--${insight.source}`;

    explanationEl.textContent = insight.explanation;

    filterChipBtn.textContent = insight.filterChip.label;
    filterChipBtn.title =
      insight.filterChip.description ?? insight.filterChip.filterExpr;
    filterChipBtn.dataset.filterExpr = insight.filterChip.filterExpr;
    filterChipBtn.setAttribute(
      'aria-label',
      `Filter similar flows: ${insight.filterChip.label}`,
    );
  };

  const applyInsight = (insight: SessionInsight | null): void => {
    currentInsight = insight;
    render(insight);
    options.onInsightChange?.(insight);
  };

  const setInsight = (insight: SessionInsight | null): void => {
    if (disposed) {
      return;
    }
    requestSeq += 1;
    isUpgrading = false;
    currentSummary = null;
    applyInsight(insight);
  };

  const upgradeWithLocalAi = async (
    summary: SessionSummary,
    seq: number,
  ): Promise<SessionInsight> => {
    if (!client) {
      return classifySessionHeuristic(summary);
    }
    isUpgrading = true;
    try {
      const llmInsight = await client.explainSession(summary);
      if (!disposed && seq === requestSeq) {
        applyInsight(llmInsight);
      }
      return llmInsight;
    } finally {
      if (seq === requestSeq) {
        isUpgrading = false;
      }
    }
  };

  const setSession = async (
    session: SessionSummary | SessionSummaryInput | null,
  ): Promise<SessionInsight | null> => {
    if (disposed) {
      return currentInsight;
    }
    requestSeq += 1;
    isUpgrading = false;
    const seq = requestSeq;

    if (!session) {
      currentSummary = null;
      applyInsight(null);
      return null;
    }

    const summary = isSessionSummary(session)
      ? session
      : buildSessionSummary(session);
    currentSummary = summary;

    // Always render deterministic heuristic insight immediately for baseline utility.
    const heuristic = classifySessionHeuristic(summary);
    applyInsight(heuristic);

    if (client) {
      const status = client.getStatus();
      if (status.state === 'ready' || status.state === 'inferring') {
        return upgradeWithLocalAi(summary, seq);
      }
    }

    return heuristic;
  };

  const onFilterChipClick = (): void => {
    if (disposed || !currentInsight) {
      return;
    }
    options.onApplyFilter?.(currentInsight.filterChip.filterExpr);
  };

  filterChipBtn.addEventListener('click', onFilterChipClick);

  const unsubscribe = client?.subscribe((status) => {
    if (disposed || !currentSummary) {
      return;
    }
    if (
      status.state === 'ready' &&
      !isUpgrading &&
      currentInsight?.source === 'heuristic'
    ) {
      requestSeq += 1;
      void upgradeWithLocalAi(currentSummary, requestSeq);
    } else if (
      status.state === 'idle' &&
      currentInsight !== null &&
      currentInsight.source !== 'heuristic'
    ) {
      requestSeq += 1;
      isUpgrading = false;
      applyInsight(classifySessionHeuristic(currentSummary));
    }
  });

  if (options.initialSession) {
    void setSession(options.initialSession);
  } else {
    render(currentInsight);
  }

  return {
    root,
    setSession,
    setInsight,
    getInsight: () => currentInsight,
    dispose: () => {
      if (disposed) {
        return;
      }
      disposed = true;
      unsubscribe?.();
      filterChipBtn.removeEventListener('click', onFilterChipClick);
      root.remove();
    },
  };
}
