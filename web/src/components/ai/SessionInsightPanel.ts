import {
  buildSessionSummary,
  classifySessionHeuristic,
  type InsightSource,
  type SessionInsight,
  type SessionSummary,
  type SessionSummaryInput,
} from '../../ai/classifier/index.ts';
import {
  buildDeterministicAskAnswer,
  sanitizeCaptureSummary,
  type CaptureSummary,
  type LocalAiAskResult,
  type LocalAiClient,
  type LocalAiStatus,
} from '../../ai/runtime/index.ts';

/** Configuration options for {@link createSessionInsightPanel}. */
export interface SessionInsightPanelOptions {
  readonly client?: LocalAiClient;
  readonly doc?: Document;
  readonly initialSession?: SessionSummary | SessionSummaryInput | null;
  readonly initialInsight?: SessionInsight | null;
  readonly captureSummary?: CaptureSummary | null;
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
  setCaptureSummary?(captureSummary: CaptureSummary | null): void;
  dispose(): void;
}

const QUICK_ASK_PROMPTS = [
  'Explain this flow',
  'Is this PQC-safe / risky?',
  'What should I check next?',
] as const;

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

function formatAnalystPillLabel(source: InsightSource): string {
  switch (source) {
    case 'heuristic':
      return 'Deterministic Heuristic';
    case 'local-llm-webgpu':
      return '✨ On-Device AI (WebGPU)';
    case 'local-llm-wasm':
      return '✨ On-Device AI (WASM)';
  }
}

function formatLatencyMs(durationMs: number | undefined): string {
  if (
    typeof durationMs !== 'number' ||
    !Number.isFinite(durationMs) ||
    durationMs < 0
  ) {
    return '';
  }
  if (durationMs >= 1000) {
    return `${(durationMs / 1000).toFixed(1)}s`;
  }
  return `${Math.round(durationMs)}ms`;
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
  let askSeq = 0;
  let isUpgrading = false;
  let isAsking = false;
  let currentSummary: SessionSummary | null = null;
  let currentInsight: SessionInsight | null = options.initialInsight ?? null;
  let currentCaptureSummary: CaptureSummary | undefined = sanitizeCaptureSummary(
    options.captureSummary ?? undefined,
  );

  const root = doc.createElement('section');
  root.className = 'ai-insight-panel';
  root.setAttribute('aria-label', 'Session security insight');

  const analystHeader = doc.createElement('div');
  analystHeader.className = 'ai-analyst-header';

  const analystTitle = doc.createElement('span');
  analystTitle.className = 'ai-analyst-title';
  analystTitle.textContent = 'AI Analyst';

  const analystStatusCluster = doc.createElement('div');
  analystStatusCluster.className = 'ai-analyst-status';

  const analystPill = doc.createElement('span');
  analystPill.className = 'ai-analyst-pill ai-analyst-pill--heuristic';
  analystPill.dataset.source = 'heuristic';
  analystPill.textContent = 'Deterministic Heuristic';

  const latencyBadge = doc.createElement('span');
  latencyBadge.className = 'ai-latency-badge';
  latencyBadge.hidden = true;

  analystStatusCluster.append(analystPill, latencyBadge);
  analystHeader.append(analystTitle, analystStatusCluster);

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

  const generatingEl = doc.createElement('div');
  generatingEl.className = 'ai-generating-indicator';
  generatingEl.hidden = true;
  generatingEl.setAttribute('role', 'status');

  const generatingDot = doc.createElement('span');
  generatingDot.className = 'ai-generating-dot';
  generatingDot.setAttribute('aria-hidden', 'true');

  const generatingText = doc.createElement('span');
  generatingText.className = 'ai-generating-text';
  generatingText.textContent = 'Generating on-device analysis…';

  generatingEl.append(generatingDot, generatingText);

  const explanationEl = doc.createElement('p');
  explanationEl.className = 'ai-insight-explanation';

  const fallbackNoticeEl = doc.createElement('p');
  fallbackNoticeEl.className = 'ai-fallback-disclosure';
  fallbackNoticeEl.hidden = true;
  fallbackNoticeEl.setAttribute('role', 'note');

  const actionsRow = doc.createElement('div');
  actionsRow.className = 'ai-insight-actions';

  const filterChipBtn = doc.createElement('button');
  filterChipBtn.type = 'button';
  filterChipBtn.className = 'ai-filter-chip';

  const enableShortcutBtn = doc.createElement('button');
  enableShortcutBtn.type = 'button';
  enableShortcutBtn.className = 'ai-shortcut-enable-btn';
  enableShortcutBtn.textContent = 'Enable On-Device AI';
  enableShortcutBtn.hidden = true;

  const reanalyseBtn = doc.createElement('button');
  reanalyseBtn.type = 'button';
  reanalyseBtn.className = 'ai-shortcut-reanalyse-btn';
  reanalyseBtn.textContent = 'Re-analyse with AI';
  reanalyseBtn.hidden = true;

  actionsRow.append(filterChipBtn, reanalyseBtn, enableShortcutBtn);

  const askSection = doc.createElement('div');
  askSection.className = 'ai-ask-section';
  askSection.hidden = true;

  const askLabel = doc.createElement('div');
  askLabel.className = 'ai-ask-label';
  askLabel.textContent = 'Ask On-Device AI';

  const askChipsRow = doc.createElement('div');
  askChipsRow.className = 'ai-ask-chips';

  const askChipButtons: HTMLButtonElement[] = [];
  for (const promptText of QUICK_ASK_PROMPTS) {
    const chip = doc.createElement('button');
    chip.type = 'button';
    chip.className = 'ai-ask-chip';
    chip.textContent = promptText;
    askChipsRow.append(chip);
    askChipButtons.push(chip);
  }

  const askInputRow = doc.createElement('div');
  askInputRow.className = 'ai-ask-row';

  const askInput = doc.createElement('input');
  askInput.type = 'text';
  askInput.className = 'ai-ask-input';
  askInput.placeholder = 'Ask about this session (e.g., cipher risk, next step)…';
  askInput.setAttribute('aria-label', 'Ask On-Device AI');

  const askSubmitBtn = doc.createElement('button');
  askSubmitBtn.type = 'button';
  askSubmitBtn.className = 'ai-ask-submit';
  askSubmitBtn.textContent = 'Ask';

  askInputRow.append(askInput, askSubmitBtn);

  const askResponseEl = doc.createElement('div');
  askResponseEl.className = 'ai-ask-response';
  askResponseEl.hidden = true;
  askResponseEl.setAttribute('aria-live', 'polite');

  const askResponseHeader = doc.createElement('div');
  askResponseHeader.className = 'ai-ask-response-header';

  const askSourceBadge = doc.createElement('span');
  askSourceBadge.className = 'ai-ask-source-badge';

  const askLatencyBadge = doc.createElement('span');
  askLatencyBadge.className = 'ai-ask-latency';
  askLatencyBadge.hidden = true;

  askResponseHeader.append(askSourceBadge, askLatencyBadge);

  const askAnswerEl = doc.createElement('p');
  askAnswerEl.className = 'ai-ask-answer';

  const askNoteEl = doc.createElement('p');
  askNoteEl.className = 'ai-ask-note';
  askNoteEl.hidden = true;

  askResponseEl.append(askResponseHeader, askAnswerEl, askNoteEl);
  askSection.append(askLabel, askChipsRow, askInputRow, askResponseEl);

  bodyEl.append(
    headerRow,
    generatingEl,
    explanationEl,
    fallbackNoticeEl,
    actionsRow,
    askSection,
  );
  root.append(analystHeader, emptyEl, bodyEl);
  container.append(root);

  const syncGeneratingAndShortcuts = (
    status: LocalAiStatus | undefined = client?.getStatus(),
  ): void => {
    const activeInfer =
      isUpgrading || (status !== undefined && status.state === 'inferring');
    generatingEl.hidden = !activeInfer || !currentInsight;
    root.classList.toggle(
      'ai-insight-panel--loading',
      activeInfer && Boolean(currentInsight),
    );

    if (!client || !status) {
      enableShortcutBtn.hidden = true;
      reanalyseBtn.hidden = true;
      return;
    }

    if (status.state === 'ready' || status.state === 'inferring') {
      enableShortcutBtn.hidden = true;
      reanalyseBtn.hidden = currentSummary === null;
      reanalyseBtn.disabled = activeInfer || currentSummary === null;
    } else if (status.state === 'downloading') {
      enableShortcutBtn.hidden = false;
      enableShortcutBtn.disabled = true;
      enableShortcutBtn.textContent = 'Downloading AI…';
      reanalyseBtn.hidden = true;
    } else if (status.state === 'idle' || status.state === 'error') {
      enableShortcutBtn.hidden = false;
      enableShortcutBtn.disabled = false;
      enableShortcutBtn.textContent = 'Enable On-Device AI';
      reanalyseBtn.hidden = true;
    } else {
      enableShortcutBtn.hidden = true;
      reanalyseBtn.hidden = true;
    }
  };

  const syncAskControls = (): void => {
    const hasSession = currentSummary !== null;
    askSection.hidden = !hasSession;
    askInput.disabled = !hasSession || isAsking;
    askSubmitBtn.disabled = !hasSession || isAsking;
    for (const chip of askChipButtons) {
      chip.disabled = !hasSession || isAsking;
    }
  };

  const renderAskLoading = (): void => {
    askResponseEl.hidden = false;
    askResponseEl.className = 'ai-ask-response ai-ask-response--loading';
    askSourceBadge.className = 'ai-ask-source-badge';
    askSourceBadge.textContent = 'Generating on-device answer…';
    delete askSourceBadge.dataset.source;
    askLatencyBadge.hidden = true;
    askLatencyBadge.textContent = '';
    askAnswerEl.textContent = '';
    askNoteEl.hidden = true;
    askNoteEl.textContent = '';
  };

  const renderAskResult = (result: LocalAiAskResult): void => {
    const isAi =
      result.source === 'local-llm-webgpu' || result.source === 'local-llm-wasm';
    askResponseEl.hidden = false;
    askResponseEl.className = isAi
      ? 'ai-ask-response ai-ask-response--ai'
      : 'ai-ask-response ai-ask-response--fallback';
    askSourceBadge.dataset.source = result.source;
    askSourceBadge.className = `ai-ask-source-badge ai-ask-source-badge--${result.source}`;
    askSourceBadge.textContent = isAi
      ? formatAnalystPillLabel(result.source)
      : 'Deterministic Fallback';

    const latencyText = formatLatencyMs(result.durationMs);
    if (latencyText && result.durationMs > 0) {
      askLatencyBadge.hidden = false;
      askLatencyBadge.textContent = latencyText;
    } else {
      askLatencyBadge.hidden = true;
      askLatencyBadge.textContent = '';
    }

    askAnswerEl.textContent = result.answer;

    if (result.fallbackUsed && result.error) {
      askNoteEl.hidden = false;
      askNoteEl.textContent = result.error;
    } else {
      askNoteEl.hidden = true;
      askNoteEl.textContent = '';
    }
  };

  const resetAskState = (): void => {
    askSeq += 1;
    isAsking = false;
    askInput.value = '';
    askResponseEl.hidden = true;
    askResponseEl.className = 'ai-ask-response';
    askSourceBadge.textContent = '';
    delete askSourceBadge.dataset.source;
    askLatencyBadge.hidden = true;
    askLatencyBadge.textContent = '';
    askAnswerEl.textContent = '';
    askNoteEl.hidden = true;
    askNoteEl.textContent = '';
    syncAskControls();
  };

  const render = (insight: SessionInsight | null): void => {
    if (!insight) {
      emptyEl.hidden = false;
      bodyEl.hidden = true;
      analystPill.textContent = 'Deterministic Heuristic';
      analystPill.dataset.source = 'heuristic';
      analystPill.className = 'ai-analyst-pill ai-analyst-pill--heuristic';
      latencyBadge.hidden = true;
      latencyBadge.textContent = '';
      categoryTag.textContent = '';
      provenanceBadge.textContent = '';
      provenanceBadge.className = 'ai-provenance-badge';
      delete provenanceBadge.dataset.source;
      explanationEl.textContent = '';
      fallbackNoticeEl.hidden = true;
      fallbackNoticeEl.textContent = '';
      filterChipBtn.textContent = '';
      delete filterChipBtn.dataset.filterExpr;
      syncGeneratingAndShortcuts();
      syncAskControls();
      return;
    }

    emptyEl.hidden = true;
    bodyEl.hidden = false;

    analystPill.textContent = formatAnalystPillLabel(insight.source);
    analystPill.dataset.source = insight.source;
    analystPill.className = `ai-analyst-pill ai-analyst-pill--${insight.source}`;

    const latencyText = formatLatencyMs(insight.durationMs);
    if (latencyText) {
      latencyBadge.hidden = false;
      latencyBadge.textContent = latencyText;
    } else {
      latencyBadge.hidden = true;
      latencyBadge.textContent = '';
    }

    categoryTag.textContent = insight.category;
    provenanceBadge.textContent = formatInsightSourceLabel(insight.source);
    provenanceBadge.dataset.source = insight.source;
    provenanceBadge.className = `ai-provenance-badge ai-provenance-badge--${insight.source}`;

    explanationEl.textContent = insight.explanation;

    if (insight.fallbackReason) {
      fallbackNoticeEl.hidden = false;
      fallbackNoticeEl.textContent = `Fallback notice: ${insight.fallbackReason}`;
    } else {
      fallbackNoticeEl.hidden = true;
      fallbackNoticeEl.textContent = '';
    }

    filterChipBtn.textContent = insight.filterChip.label;
    filterChipBtn.title =
      insight.filterChip.description ?? insight.filterChip.filterExpr;
    filterChipBtn.dataset.filterExpr = insight.filterChip.filterExpr;
    filterChipBtn.setAttribute(
      'aria-label',
      `Filter similar flows: ${insight.filterChip.label}`,
    );

    syncGeneratingAndShortcuts();
    syncAskControls();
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
    resetAskState();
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
    syncGeneratingAndShortcuts();
    try {
      const llmInsight = await client.explainSession(summary);
      if (!disposed && seq === requestSeq) {
        isUpgrading = false;
        applyInsight(llmInsight);
      }
      return llmInsight;
    } finally {
      if (seq === requestSeq) {
        isUpgrading = false;
        if (!disposed) {
          syncGeneratingAndShortcuts();
        }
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
    resetAskState();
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

  const askQuestion = async (rawQuestion: string): Promise<void> => {
    if (disposed || !currentSummary) {
      return;
    }
    const question = rawQuestion.trim();
    if (!question) {
      return;
    }

    askSeq += 1;
    const seq = askSeq;
    const targetSummary = currentSummary;
    isAsking = true;
    syncAskControls();
    renderAskLoading();

    try {
      const result: LocalAiAskResult = client
        ? await client.askSession(question, targetSummary, currentCaptureSummary)
        : {
            answer: buildDeterministicAskAnswer(
              question,
              targetSummary,
              currentCaptureSummary,
            ),
            source: 'heuristic',
            durationMs: 0,
            fallbackUsed: true,
            error: 'Deterministic grounded answer (no AI client attached).',
          };

      if (!disposed && seq === askSeq) {
        isAsking = false;
        syncAskControls();
        renderAskResult(result);
      }
    } catch (err) {
      if (!disposed && seq === askSeq) {
        isAsking = false;
        syncAskControls();
        renderAskResult({
          answer: buildDeterministicAskAnswer(
            question,
            targetSummary,
            currentCaptureSummary,
          ),
          source: 'heuristic',
          durationMs: 0,
          fallbackUsed: true,
          error: err instanceof Error ? err.message : String(err),
        });
      }
    }
  };

  const onFilterChipClick = (): void => {
    if (disposed || !currentInsight) {
      return;
    }
    options.onApplyFilter?.(currentInsight.filterChip.filterExpr);
  };

  const onEnableShortcutClick = (): void => {
    if (disposed || !client) {
      return;
    }
    void client.enableLocalAI();
  };

  const onReanalyseClick = (): void => {
    if (disposed || !client || !currentSummary || isUpgrading) {
      return;
    }
    const status = client.getStatus();
    if (status.state !== 'ready' && status.state !== 'inferring') {
      return;
    }
    requestSeq += 1;
    void upgradeWithLocalAi(currentSummary, requestSeq);
  };

  const onAskSubmitClick = (): void => {
    void askQuestion(askInput.value);
  };

  const onAskInputKeyDown = (event: Event): void => {
    const keyEvent = event as KeyboardEvent;
    if (keyEvent.key === 'Enter') {
      keyEvent.preventDefault?.();
      void askQuestion(askInput.value);
    }
  };

  const chipListeners: Array<() => void> = [];
  for (const chip of askChipButtons) {
    const handler = (): void => {
      const prompt = chip.textContent ?? '';
      askInput.value = prompt;
      void askQuestion(prompt);
    };
    chip.addEventListener('click', handler);
    chipListeners.push(() => chip.removeEventListener('click', handler));
  }

  filterChipBtn.addEventListener('click', onFilterChipClick);
  enableShortcutBtn.addEventListener('click', onEnableShortcutClick);
  reanalyseBtn.addEventListener('click', onReanalyseClick);
  askSubmitBtn.addEventListener('click', onAskSubmitClick);
  askInput.addEventListener('keydown', onAskInputKeyDown);

  const unsubscribe = client?.subscribe((status) => {
    if (disposed) {
      return;
    }
    syncGeneratingAndShortcuts(status);
    if (!currentSummary) {
      return;
    }
    if (
      status.state === 'ready' &&
      !isUpgrading &&
      currentInsight?.source === 'heuristic' &&
      !currentInsight.fallbackReason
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
    setCaptureSummary: (captureSummary: CaptureSummary | null) => {
      if (disposed) {
        return;
      }
      currentCaptureSummary = sanitizeCaptureSummary(
        captureSummary ?? undefined,
      );
    },
    dispose: () => {
      if (disposed) {
        return;
      }
      disposed = true;
      unsubscribe?.();
      filterChipBtn.removeEventListener('click', onFilterChipClick);
      enableShortcutBtn.removeEventListener('click', onEnableShortcutClick);
      reanalyseBtn.removeEventListener('click', onReanalyseClick);
      askSubmitBtn.removeEventListener('click', onAskSubmitClick);
      askInput.removeEventListener('keydown', onAskInputKeyDown);
      for (const cleanup of chipListeners) {
        cleanup();
      }
      root.remove();
    },
  };
}
