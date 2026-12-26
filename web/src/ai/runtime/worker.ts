import {
  compileFilter,
  parseFilter,
  type FilterableRecord,
  type FilterExpr,
} from '../../filter/index.ts';
import {
  classifySessionHeuristic,
  SESSION_CATEGORIES,
  type FilterChipSpec,
  type InsightSource,
  type SessionCategory,
  type SessionInsight,
  type SessionSummary,
} from '../classifier/index.ts';
import { isCategoryConsistentWithSummary } from '../classifier/heuristic.ts';
import {
  DEFAULT_INFER_TIMEOUT_MS,
  formatLocalAiError,
  LOCAL_AI_MODEL_MANIFEST,
  type DownloadProgress,
  type LocalAiBackend,
  type LocalAiDiagnostic,
  type LocalAiWorkerRequest,
  type LocalAiWorkerResponse,
} from './protocol.ts';

/** Minimal chat message shape accepted by `@huggingface/transformers` v3 text-generation pipelines. */
export interface ChatMessage {
  readonly role: 'system' | 'user' | 'assistant';
  readonly content: string;
}

/** Minimal pipeline function signature used by the local AI worker. */
export type TextGenerationRunner = ((
  input: string | ChatMessage[],
  options?: {
    max_new_tokens?: number;
    do_sample?: boolean;
    temperature?: number;
    return_full_text?: boolean;
  },
) => Promise<unknown>) & {
  dispose?: () => Promise<void> | void;
};

/** ONNX Runtime Web WASM backend environment settings exposed by `@huggingface/transformers`. */
export interface OnnxWasmEnvLike {
  wasmPaths?: string | Record<string, string>;
  numThreads?: number;
  proxy?: boolean;
}

/** Subset of `@huggingface/transformers` v3 used by the worker. */
export interface TransformersModuleLike {
  readonly env?: {
    allowLocalModels?: boolean;
    allowRemoteModels?: boolean;
    useBrowserCache?: boolean;
    backends?: {
      onnx?: {
        wasm?: OnnxWasmEnvLike;
      };
    };
  };
  readonly pipeline: (
    task: 'text-generation',
    model: string,
    options?: {
      device?: LocalAiBackend;
      dtype?: string;
      progress_callback?: (info: Record<string, unknown>) => void;
    },
  ) => Promise<TextGenerationRunner>;
}

/** Minimal WebGPU device surface used to verify device creation and release it. */
export interface GpuDeviceLike {
  readonly destroy?: () => void;
}

/** Minimal WebGPU adapter surface used to check `shader-f16` capability and device creation. */
export interface GpuAdapterLike {
  readonly features?: {
    readonly has?: (feature: string) => boolean;
  };
  readonly requestDevice?: () => Promise<GpuDeviceLike | null | undefined>;
}

/** Detected WebGPU availability and `shader-f16` capability. */
export interface WebGpuCapabilities {
  readonly supported: boolean;
  readonly hasShaderF16: boolean;
}

/** Minimal navigator surface used for WebGPU adapter detection and mobile/WebKit detection. */
export interface NavigatorGpuLike {
  readonly userAgent?: string;
  readonly platform?: string;
  readonly maxTouchPoints?: number;
  readonly gpu?: {
    readonly requestAdapter?: () => Promise<unknown | null>;
  };
}

/** Injectable dependencies for testing the Web Worker runtime without a real browser Worker. */
export interface WorkerRuntimeDeps {
  readonly loadTransformers?: () => Promise<TransformersModuleLike>;
  readonly getNavigator?: () => NavigatorGpuLike | undefined;
  readonly isWasmSupported?: () => boolean;
  readonly getLocationHref?: () => string | undefined;
  readonly isCrossOriginIsolated?: () => boolean;
}

const CATEGORY_SET: ReadonlySet<string> = new Set(SESSION_CATEGORIES);
const MAX_EXPLANATION_LENGTH = 500;

const SYSTEM_PROMPT = [
  'You are a network security session analyst.',
  'Given a privacy-sanitized SessionSummary JSON object, reply with ONLY a single valid JSON object (no markdown, no prose) with keys:',
  `"category": one of ${JSON.stringify(SESSION_CATEGORIES)},`,
  '"explanation": 1-2 concise sentences explaining the session posture or anomaly,',
  '"filterChip": { "label": short string, "filterExpr": display filter expression },',
  '"confidence": number between 0 and 1.',
].join(' ');

/** Builds the compact chat prompt from an allowlist-only {@link SessionSummary}. */
export function buildSessionPromptMessages(
  summary: SessionSummary,
): ChatMessage[] {
  return [
    { role: 'system', content: SYSTEM_PROMPT },
    { role: 'user', content: JSON.stringify(summary) },
  ];
}

function normalizeProgress(raw: Record<string, unknown>): DownloadProgress {
  const status = typeof raw.status === 'string' ? raw.status : 'progress';
  const file = typeof raw.file === 'string' ? raw.file : undefined;
  const progress =
    typeof raw.progress === 'number' && Number.isFinite(raw.progress)
      ? raw.progress
      : undefined;
  const loaded =
    typeof raw.loaded === 'number' && Number.isFinite(raw.loaded)
      ? raw.loaded
      : undefined;
  const total =
    typeof raw.total === 'number' && Number.isFinite(raw.total)
      ? raw.total
      : undefined;

  return {
    status,
    ...(file !== undefined ? { file } : {}),
    ...(progress !== undefined ? { progress } : {}),
    ...(loaded !== undefined ? { loaded } : {}),
    ...(total !== undefined ? { total } : {}),
  };
}

function extractGeneratedText(output: unknown): string | null {
  const first = Array.isArray(output) ? output[0] : output;
  if (typeof first === 'string') {
    return first;
  }
  if (!first || typeof first !== 'object') {
    return null;
  }

  const generated = (first as { generated_text?: unknown }).generated_text;
  if (typeof generated === 'string') {
    return generated;
  }
  if (Array.isArray(generated)) {
    for (let i = generated.length - 1; i >= 0; i--) {
      const msg = generated[i] as { role?: unknown; content?: unknown } | null;
      if (msg && typeof msg.content === 'string') {
        if (!msg.role || msg.role === 'assistant') {
          return msg.content;
        }
      }
    }
  }
  return null;
}

function extractJsonObject(text: string): Record<string, unknown> | null {
  const trimmed = text.trim();
  if (!trimmed) {
    return null;
  }

  const start = trimmed.indexOf('{');
  const end = trimmed.lastIndexOf('}');
  if (start === -1 || end <= start) {
    return null;
  }

  try {
    const parsed: unknown = JSON.parse(trimmed.slice(start, end + 1));
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    return null;
  }
  return null;
}

function buildFilterableRecord(summary: SessionSummary): FilterableRecord {
  return {
    session: summary.sessionId,
    proto: summary.protocol,
    ...(summary.srcPort !== undefined ? { srcPort: summary.srcPort } : {}),
    ...(summary.dstPort !== undefined ? { dstPort: summary.dstPort } : {}),
    ...(summary.hasReset ? { tcpFlagsRst: true } : {}),
    ...(summary.hasRetransmit ? { tcpRetransmit: true } : {}),
    ...(summary.tlsVersion !== undefined
      ? { tlsVersion: summary.tlsVersion }
      : {}),
    ...(summary.tlsPosture === 'pqc' || summary.tlsPosture === 'hybrid'
      ? { tlsPqc: true }
      : summary.tlsPosture !== undefined
        ? { tlsPqc: false }
        : {}),
    ...(summary.tlsPosture !== undefined
      ? { tlsPosture: summary.tlsPosture }
      : {}),
    ...(summary.sni !== undefined ? { tlsSni: summary.sni } : {}),
    ...(summary.ja4 !== undefined ? { tlsJa4: summary.ja4 } : {}),
    ...(summary.dnsQname !== undefined ? { dnsQname: summary.dnsQname } : {}),
    ...(summary.dnsRcode !== undefined ? { dnsRcode: summary.dnsRcode } : {}),
    ...(summary.asn !== undefined ? { asnDst: summary.asn } : {}),
    ...(summary.asnOrg !== undefined ? { asnOrgDst: summary.asnOrg } : {}),
  };
}

function normalizeAsnLiteral(raw: string): string {
  const trimmed = raw.trim().toUpperCase();
  return trimmed.startsWith('AS') ? trimmed : `AS${trimmed}`;
}

function matchStringField(
  candidate: string | undefined,
  operator: '==' | '!=' | 'contains',
  literal: string,
  caseInsensitive: boolean,
): boolean {
  if (candidate === undefined || operator === '!=') {
    return false;
  }
  const left = caseInsensitive ? candidate.toLowerCase() : candidate;
  const right = caseInsensitive ? literal.toLowerCase() : literal;
  return operator === 'contains' ? left.includes(right) : left === right;
}

function isNonEnumLiteralValid(
  node: FilterExpr,
  summary: SessionSummary,
): boolean {
  switch (node.kind) {
    case 'logical':
      return (
        isNonEnumLiteralValid(node.left, summary) &&
        isNonEnumLiteralValid(node.right, summary)
      );
    case 'not':
      return isNonEnumLiteralValid(node.operand, summary);
    case 'flag':
      return true;
    case 'comparison': {
      const { field, operator, value } = node;
      if (
        field === 'ip' ||
        field === 'ip.src' ||
        field === 'ip.dst' ||
        field === 'net' ||
        operator === '!='
      ) {
        return false;
      }
      const strVal = String(value.value);
      switch (field) {
        case 'session':
          return matchStringField(summary.sessionId, operator, strVal, false);
        case 'asn':
          return (
            summary.asn !== undefined &&
            normalizeAsnLiteral(summary.asn) === normalizeAsnLiteral(strVal)
          );
        case 'asn.org':
          return matchStringField(summary.asnOrg, operator, strVal, false);
        case 'port':
          return (
            typeof value.value === 'number' &&
            (summary.srcPort === value.value || summary.dstPort === value.value)
          );
        case 'tls.version':
          return matchStringField(summary.tlsVersion, operator, strVal, true);
        case 'tls.sni':
          return matchStringField(summary.sni, operator, strVal, true);
        case 'tls.ja4':
          return matchStringField(summary.ja4, operator, strVal, true);
        case 'dns.qname':
          return matchStringField(summary.dnsQname, operator, strVal, true);
        case 'dns.rcode':
          return matchStringField(summary.dnsRcode, operator, strVal, true);
        default:
          return true;
      }
    }
  }
}

function isAstGroundedInSummary(
  node: FilterExpr,
  summary: SessionSummary,
): boolean {
  switch (node.kind) {
    case 'logical':
      if (node.operator === '&&') {
        return (
          isAstGroundedInSummary(node.left, summary) &&
          isAstGroundedInSummary(node.right, summary)
        );
      }
      return (
        isAstGroundedInSummary(node.left, summary) ||
        isAstGroundedInSummary(node.right, summary)
      );
    case 'not':
      return false;
    case 'flag':
      switch (node.field) {
        case 'tcp.retransmit':
          return summary.hasRetransmit || (summary.retransmitCount ?? 0) > 0;
        case 'tcp.flags.rst':
          return summary.hasReset || (summary.resetCount ?? 0) > 0;
        case 'tls.pqc':
          return (
            summary.tlsPosture === 'pqc' || summary.tlsPosture === 'hybrid'
          );
        default:
          return false;
      }
    case 'comparison': {
      const { field, operator, value } = node;
      if (operator === '!=') {
        return false;
      }
      switch (field) {
        case 'proto':
          return (
            summary.protocol.toLowerCase() === String(value.value).toLowerCase()
          );
        case 'tls.posture':
          return (
            summary.tlsPosture !== undefined &&
            summary.tlsPosture.toLowerCase() ===
              String(value.value).toLowerCase()
          );
        case 'tls.pqc': {
          const isPqc =
            summary.tlsPosture === 'pqc' || summary.tlsPosture === 'hybrid';
          return summary.tlsPosture !== undefined && value.value === isPqc;
        }
        case 'tcp.retransmit':
          return (
            value.value ===
            (summary.hasRetransmit || (summary.retransmitCount ?? 0) > 0)
          );
        case 'tcp.flags.rst':
          return (
            value.value === (summary.hasReset || (summary.resetCount ?? 0) > 0)
          );
        default:
          return isNonEnumLiteralValid(node, summary);
      }
    }
  }
}

function parseValidatedFilterChip(
  raw: unknown,
  summary: SessionSummary,
): FilterChipSpec | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return null;
  }
  const obj = raw as {
    label?: unknown;
    filterExpr?: unknown;
    description?: unknown;
  };
  if (
    typeof obj.label !== 'string' ||
    obj.label.trim().length === 0 ||
    typeof obj.filterExpr !== 'string' ||
    obj.filterExpr.trim().length === 0
  ) {
    return null;
  }

  const filterExpr = obj.filterExpr.trim();
  const parsedFilter = parseFilter(filterExpr);
  if (!parsedFilter.ast || parsedFilter.diagnostics.length > 0) {
    return null;
  }

  const compiled = compileFilter(filterExpr);
  if (!compiled.ok || compiled.diagnostics.length > 0) {
    return null;
  }

  if (
    !isNonEnumLiteralValid(parsedFilter.ast, summary) ||
    !isAstGroundedInSummary(parsedFilter.ast, summary) ||
    !compiled.predicate(buildFilterableRecord(summary))
  ) {
    return null;
  }

  return {
    label: obj.label.trim().slice(0, 48),
    filterExpr,
    ...(typeof obj.description === 'string' && obj.description.trim().length > 0
      ? { description: obj.description.trim().slice(0, 120) }
      : {}),
  };
}

function hasGroundedExplanation(
  explanation: string,
  summary: SessionSummary,
): boolean {
  const lower = explanation.toLowerCase();
  const factTokens: string[] = [];

  const pushStr = (val: string | undefined): void => {
    if (val && val.trim().length > 0) {
      factTokens.push(val.trim().toLowerCase());
    }
  };

  pushStr(summary.sni);
  pushStr(summary.pqcKeyExchange);
  pushStr(summary.ja4);
  pushStr(summary.dnsQname);
  pushStr(summary.dnsRcode);
  pushStr(summary.alpn);
  pushStr(summary.asn);
  pushStr(summary.asnOrg);

  if (summary.tlsVersion) {
    const ver = summary.tlsVersion.trim().toLowerCase();
    factTokens.push(ver);
    const numMatch = ver.match(/\d+\.\d+/);
    if (numMatch) {
      factTokens.push(numMatch[0]);
    }
  }
  if (summary.tlsPosture && summary.tlsPosture !== 'unknown') {
    factTokens.push(summary.tlsPosture.toLowerCase());
  }
  if (summary.protocol && summary.protocol !== 'unknown') {
    factTokens.push(summary.protocol.toLowerCase());
  }
  if (summary.sessionId && summary.sessionId !== 'unknown-session') {
    factTokens.push(summary.sessionId.toLowerCase());
  }
  if (summary.srcPort !== undefined) {
    factTokens.push(String(summary.srcPort));
  }
  if (summary.dstPort !== undefined) {
    factTokens.push(String(summary.dstPort));
  }
  if (summary.packetCount > 0) {
    factTokens.push(String(summary.packetCount));
  }
  if (summary.byteCount > 0) {
    factTokens.push(String(summary.byteCount));
  }
  if (summary.retransmitCount !== undefined && summary.retransmitCount > 0) {
    factTokens.push(String(summary.retransmitCount));
  }
  if (summary.resetCount !== undefined && summary.resetCount > 0) {
    factTokens.push(String(summary.resetCount));
  }
  if (summary.nxdomainCount !== undefined && summary.nxdomainCount > 0) {
    factTokens.push(String(summary.nxdomainCount));
  }

  return factTokens.some((token) => lower.includes(token));
}

/**
 * Parses raw LLM text generation output into a validated {@link SessionInsight},
 * returning `null` if required fields are missing, malformed, contradictory,
 * ungrounded, or contain an invalid/hallucinated filter chip.
 */
export function parseModelInsightResponse(
  rawOutput: unknown,
  summary: SessionSummary,
  backend: LocalAiBackend,
): SessionInsight | null {
  const text = extractGeneratedText(rawOutput);
  if (!text) {
    return null;
  }

  const parsed = extractJsonObject(text);
  if (!parsed) {
    return null;
  }

  const rawCategory = parsed.category;
  if (typeof rawCategory !== 'string' || !CATEGORY_SET.has(rawCategory)) {
    return null;
  }
  const category = rawCategory as SessionCategory;
  if (!isCategoryConsistentWithSummary(category, summary)) {
    return null;
  }

  const explanation =
    typeof parsed.explanation === 'string' ? parsed.explanation.trim() : '';
  if (!explanation || !hasGroundedExplanation(explanation, summary)) {
    return null;
  }

  const filterChip = parseValidatedFilterChip(parsed.filterChip, summary);
  if (!filterChip) {
    return null;
  }

  const source: InsightSource =
    backend === 'webgpu' ? 'local-llm-webgpu' : 'local-llm-wasm';

  const rawConfidence = parsed.confidence;
  const confidence =
    typeof rawConfidence === 'number' &&
    Number.isFinite(rawConfidence) &&
    rawConfidence >= 0 &&
    rawConfidence <= 1
      ? rawConfidence
      : 0.85;

  return {
    category,
    explanation: explanation.slice(0, MAX_EXPLANATION_LENGTH),
    source,
    filterChip,
    confidence,
  };
}

const MOBILE_UA_RE = /iphone|ipad|ipod|android|mobile/i;

/**
 * Returns `true` on mobile/iOS/iPadOS/Android browsers (including iPadOS
 * desktop-mode where `platform === 'MacIntel'` or `Macintosh` UA has
 * `maxTouchPoints > 1`) so they default directly to single-threaded WASM `q8`.
 */
export function shouldPreferWasmBackend(
  nav: NavigatorGpuLike | undefined = (
    globalThis as { navigator?: NavigatorGpuLike }
  ).navigator,
): boolean {
  if (!nav) {
    return false;
  }
  const ua = nav.userAgent ?? '';
  if (MOBILE_UA_RE.test(ua)) {
    return true;
  }
  const isMacLike =
    nav.platform === 'MacIntel' || /macintosh/i.test(ua);
  return isMacLike && (nav.maxTouchPoints ?? 0) > 1;
}

/**
 * Detects whether WebGPU is usable (including `adapter.requestDevice()`) and
 * whether the adapter supports `shader-f16` (required for `q4f16` weights).
 */
export async function detectWebGpuCapabilities(
  nav: NavigatorGpuLike | undefined = (
    globalThis as { navigator?: NavigatorGpuLike }
  ).navigator,
): Promise<WebGpuCapabilities> {
  if (!nav?.gpu || typeof nav.gpu.requestAdapter !== 'function') {
    return { supported: false, hasShaderF16: false };
  }
  try {
    const adapter = (await nav.gpu.requestAdapter()) as GpuAdapterLike | null;
    if (!adapter || typeof adapter.requestDevice !== 'function') {
      return { supported: false, hasShaderF16: false };
    }
    const device = await adapter.requestDevice();
    if (!device) {
      return { supported: false, hasShaderF16: false };
    }
    try {
      const hasShaderF16 =
        typeof adapter.features?.has === 'function' &&
        Boolean(adapter.features.has('shader-f16'));
      return { supported: true, hasShaderF16 };
    } finally {
      device.destroy?.();
    }
  } catch {
    return { supported: false, hasShaderF16: false };
  }
}

/** Detects whether WebGPU is usable in the current execution environment. */
export async function detectWebGpuSupport(
  nav: NavigatorGpuLike | undefined = (
    globalThis as { navigator?: NavigatorGpuLike }
  ).navigator,
): Promise<boolean> {
  const { supported } = await detectWebGpuCapabilities(nav);
  return supported;
}

/**
 * Resolves the same-origin `/onnx/` base URL for self-hosted ONNX Runtime Web
 * WASM assets, avoiding third-party CDN fallbacks blocked by strict CSP.
 */
export function resolveOnnxWasmBaseUrl(
  locationHref: string | undefined = (
    globalThis as { location?: { href?: string } }
  ).location?.href,
): string {
  if (!locationHref) {
    return '/onnx/';
  }
  try {
    const parsed = new URL(locationHref);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return `${parsed.origin}/onnx/`;
    }
  } catch {
    // Fall back to relative `/onnx/` when locationHref is not a valid URL.
  }
  return '/onnx/';
}

async function defaultLoadTransformers(): Promise<TransformersModuleLike> {
  const mod = await import('@huggingface/transformers');
  return mod as unknown as TransformersModuleLike;
}

function defaultIsWasmSupported(): boolean {
  return typeof WebAssembly === 'object' && typeof WebAssembly.instantiate === 'function';
}

function withTimeout<T>(promise: Promise<T>, timeoutMs: number): Promise<T> {
  let timerId: ReturnType<typeof setTimeout> | undefined;
  const timeoutPromise = new Promise<never>((_, reject) => {
    timerId = setTimeout(() => {
      reject(new Error(`Local AI inference timed out after ${timeoutMs}ms`));
    }, timeoutMs);
  });

  return Promise.race([promise, timeoutPromise]).finally(() => {
    if (timerId !== undefined) {
      clearTimeout(timerId);
    }
  });
}

/**
 * Creates the message handler for the dedicated local AI Web Worker.
 * Model weights are only loaded when an explicit `'init'` request is received.
 */
export function createLocalAiWorkerHandler(
  postResponse: (response: LocalAiWorkerResponse) => void,
  deps: WorkerRuntimeDeps = {},
): (event: Pick<MessageEvent<LocalAiWorkerRequest>, 'data'>) => Promise<void> {
  const loadTransformers = deps.loadTransformers ?? defaultLoadTransformers;
  const getNavigator =
    deps.getNavigator ??
    (() => (globalThis as { navigator?: NavigatorGpuLike }).navigator);
  const isWasmSupported = deps.isWasmSupported ?? defaultIsWasmSupported;
  const getLocationHref =
    deps.getLocationHref ??
    (() => (globalThis as { location?: { href?: string } }).location?.href);

  let generator: TextGenerationRunner | null = null;
  let activeBackend: LocalAiBackend | null = null;
  let activeDiagnostic: LocalAiDiagnostic | null = null;
  let initPromise: Promise<{
    readonly backend: LocalAiBackend;
    readonly diagnostic: LocalAiDiagnostic | null;
  }> | null = null;

  async function initializePipeline(
    preferredBackend?: LocalAiBackend,
  ): Promise<{
    readonly backend: LocalAiBackend;
    readonly diagnostic: LocalAiDiagnostic | null;
  }> {
    if (generator && activeBackend) {
      return { backend: activeBackend, diagnostic: activeDiagnostic };
    }
    if (initPromise) {
      return initPromise;
    }

    initPromise = (async () => {
      const nav = getNavigator();
      const preferWasm =
        preferredBackend === 'wasm' || shouldPreferWasmBackend(nav);
      const hasWasm = isWasmSupported();

      let canUseWebGpuF16 = false;
      let webgpuSupported = false;

      if (!preferWasm) {
        const webgpu = await detectWebGpuCapabilities(nav);
        webgpuSupported = webgpu.supported;
        canUseWebGpuF16 = webgpu.supported && webgpu.hasShaderF16;
      }

      if (!canUseWebGpuF16 && !hasWasm) {
        const err = new Error(
          webgpuSupported
            ? 'WebGPU adapter lacks shader-f16 support and WebAssembly is unavailable in this browser.'
            : preferWasm
              ? 'WebAssembly is unavailable in this browser.'
              : 'Neither WebGPU nor WebAssembly is supported in this browser.',
        );
        (err as Error & { unsupported?: boolean }).unsupported = true;
        throw err;
      }

      postResponse({
        type: 'state',
        state: 'downloading',
        backend: null,
        diagnostic: null,
      });

      const transformers = await loadTransformers();
      if (transformers.env) {
        transformers.env.allowLocalModels = false;
        transformers.env.allowRemoteModels = true;
        transformers.env.useBrowserCache = true;
        const backends = (transformers.env.backends ??= {});
        const onnx = (backends.onnx ??= {});
        const wasm = (onnx.wasm ??= {});
        wasm.wasmPaths = resolveOnnxWasmBaseUrl(getLocationHref());
        // Force single-threaded WASM inside the worker to prevent nested ONNX
        // pthread workers and iOS Safari JetSam OOM kills, even when COI is true.
        wasm.numThreads = 1;
        wasm.proxy = false;
      }

      const progressCallback = (info: Record<string, unknown>) => {
        postResponse({ type: 'progress', progress: normalizeProgress(info) });
      };

      let fallbackDiagnostic: LocalAiDiagnostic | null = null;

      if (canUseWebGpuF16) {
        try {
          generator = await transformers.pipeline(
            LOCAL_AI_MODEL_MANIFEST.task,
            LOCAL_AI_MODEL_MANIFEST.modelId,
            {
              device: 'webgpu',
              dtype: LOCAL_AI_MODEL_MANIFEST.webgpuDtype,
              progress_callback: progressCallback,
            },
          );
          activeBackend = 'webgpu';
          activeDiagnostic = null;
          return { backend: 'webgpu' as const, diagnostic: null };
        } catch (webgpuErr) {
          if (!hasWasm) {
            throw webgpuErr;
          }
          // Do NOT retry WASM inside the same worker: failed WebGPU ORT
          // initialization can leave the shared WASM heap corrupted.
          const detail =
            webgpuErr instanceof Error ? webgpuErr.message : String(webgpuErr);
          const fallbackErr = new Error(detail) as Error & {
            fallbackToWasm?: boolean;
            diagnostic?: LocalAiDiagnostic;
          };
          fallbackErr.fallbackToWasm = true;
          fallbackErr.diagnostic = {
            code: 'webgpu-init-failed-fallback-wasm',
            severity: 'warning',
            message:
              'WebGPU initialization failed; falling back to WebAssembly (WASM) backend.',
            detail,
          };
          throw fallbackErr;
        }
      } else if (!preferWasm && hasWasm) {
        fallbackDiagnostic = {
          code: 'webgpu-unavailable-fallback-wasm',
          severity: 'warning',
          message: webgpuSupported
            ? 'WebGPU adapter lacks shader-f16 support; falling back to WebAssembly (WASM) backend.'
            : 'WebGPU adapter unavailable; falling back to WebAssembly (WASM) backend.',
        };
      }

      generator = await transformers.pipeline(
        LOCAL_AI_MODEL_MANIFEST.task,
        LOCAL_AI_MODEL_MANIFEST.modelId,
        {
          device: 'wasm',
          dtype: LOCAL_AI_MODEL_MANIFEST.wasmDtype,
          progress_callback: progressCallback,
        },
      );
      activeBackend = 'wasm';
      activeDiagnostic = fallbackDiagnostic;
      return { backend: 'wasm' as const, diagnostic: fallbackDiagnostic };
    })().catch((err) => {
      initPromise = null;
      generator = null;
      activeBackend = null;
      activeDiagnostic = null;
      throw err;
    });

    return initPromise;
  }

  async function handleInit(
    requestId: string,
    preferredBackend?: LocalAiBackend,
  ): Promise<void> {
    try {
      const { backend, diagnostic } = await initializePipeline(preferredBackend);
      postResponse({
        type: 'state',
        state: 'ready',
        backend,
        error: null,
        diagnostic,
      });
      postResponse({
        type: 'init_result',
        requestId,
        ok: true,
        backend,
        diagnostic,
      });
    } catch (err) {
      const typedErr = err as {
        unsupported?: boolean;
        fallbackToWasm?: boolean;
        diagnostic?: LocalAiDiagnostic;
      } | null;

      if (typedErr?.fallbackToWasm) {
        const message = err instanceof Error ? err.message : String(err);
        postResponse({
          type: 'init_result',
          requestId,
          ok: false,
          fallbackToWasm: true,
          error: message,
          diagnostic: typedErr.diagnostic ?? null,
        });
        return;
      }

      const unsupported = Boolean(typedErr?.unsupported);
      const formatted = formatLocalAiError(err);
      const diagnostic = unsupported ? null : formatted.diagnostic;
      postResponse({
        type: 'state',
        state: unsupported ? 'unsupported' : 'error',
        backend: null,
        error: formatted.message,
        diagnostic,
      });
      postResponse({
        type: 'init_result',
        requestId,
        ok: false,
        unsupported,
        error: formatted.message,
        diagnostic,
      });
    }
  }

  async function handleInfer(
    requestId: string,
    summary: SessionSummary,
    timeoutMs: number = DEFAULT_INFER_TIMEOUT_MS,
  ): Promise<void> {
    if (!generator || !activeBackend) {
      postResponse({
        type: 'infer_result',
        requestId,
        insight: classifySessionHeuristic(summary),
        fallbackUsed: true,
        error: 'Local AI model is not initialized.',
      });
      return;
    }

    const backend = activeBackend;
    postResponse({ type: 'state', state: 'inferring', backend, error: null });

    try {
      const messages = buildSessionPromptMessages(summary);
      const output = await withTimeout(
        generator(messages, {
          max_new_tokens: 180,
          do_sample: false,
          temperature: 0,
          return_full_text: false,
        }),
        timeoutMs,
      );

      const insight = parseModelInsightResponse(output, summary, backend);
      if (insight) {
        postResponse({ type: 'state', state: 'ready', backend, error: null });
        postResponse({
          type: 'infer_result',
          requestId,
          insight,
          fallbackUsed: false,
        });
        return;
      }

      postResponse({ type: 'state', state: 'ready', backend, error: null });
      postResponse({
        type: 'infer_result',
        requestId,
        insight: classifySessionHeuristic(summary),
        fallbackUsed: true,
        error: 'Malformed model output; fell back to deterministic heuristic.',
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      postResponse({ type: 'state', state: 'ready', backend, error: null });
      postResponse({
        type: 'infer_result',
        requestId,
        insight: classifySessionHeuristic(summary),
        fallbackUsed: true,
        error: message,
      });
    }
  }

  async function handleDispose(requestId?: string): Promise<void> {
    const current = generator;
    generator = null;
    activeBackend = null;
    activeDiagnostic = null;
    initPromise = null;
    if (current && typeof current.dispose === 'function') {
      try {
        await current.dispose();
      } catch {
        // Ignore disposal errors during teardown.
      }
    }
    postResponse({ type: 'state', state: 'idle', backend: null, error: null });
    postResponse({ type: 'dispose_result', ...(requestId ? { requestId } : {}) });
  }

  return async (event) => {
    const req = event.data;
    switch (req.type) {
      case 'init':
        await handleInit(req.requestId, req.preferredBackend);
        break;
      case 'infer':
        await handleInfer(req.requestId, req.summary, req.timeoutMs);
        break;
      case 'dispose':
        await handleDispose(req.requestId);
        break;
    }
  };
}

interface WorkerScopeLike {
  onmessage: ((event: MessageEvent<LocalAiWorkerRequest>) => void) | null;
  postMessage(message: LocalAiWorkerResponse): void;
}

const maybeWorkerScope = globalThis as unknown as Partial<WorkerScopeLike> & {
  WorkerGlobalScope?: unknown;
};

if (
  typeof maybeWorkerScope.WorkerGlobalScope !== 'undefined' &&
  typeof maybeWorkerScope.postMessage === 'function'
) {
  maybeWorkerScope.onmessage = createLocalAiWorkerHandler((msg) =>
    maybeWorkerScope.postMessage!(msg),
  );
}
