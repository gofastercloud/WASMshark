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
  type CaptureSummary,
  type DownloadProgress,
  type LocalAiAskResult,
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
    repetition_penalty?: number;
    no_repeat_ngram_size?: number;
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
const ANALYST_MAX_NEW_TOKENS = 96;
const MAX_QUESTION_LENGTH = 300;
const MAX_TOP_LIST_ITEMS = 5;

const ANALYST_SYSTEM_PROMPT = [
  'You are a concise network security analyst.',
  'Write 2 short factual plain-English sentences (2-3 sentence max) summarizing the traffic, cryptographic/TLS posture, and any anomalies.',
  'Use only the provided facts; do not invent attacks, compromise claims, or repeat phrases.',
  'Do not output JSON, markdown, or code blocks.',
].join(' ');

const ASK_SYSTEM_PROMPT = [
  'You are a concise network security analyst answering a question about a network session and optional capture summary.',
  'Answer in 2 short factual plain-English sentences using ONLY the provided facts.',
  'Do not invent attacks, compromise claims, or repeat phrases. Do not output JSON, markdown, or code blocks.',
].join(' ');

function formatSessionFactsBullets(summary: SessionSummary): string {
  const lines: string[] = [];
  const portPart =
    summary.srcPort !== undefined && summary.dstPort !== undefined
      ? ` (ports ${summary.srcPort} -> ${summary.dstPort})`
      : summary.dstPort !== undefined
        ? ` (port ${summary.dstPort})`
        : summary.srcPort !== undefined
          ? ` (srcPort ${summary.srcPort})`
          : '';
  lines.push(`- Protocol: ${summary.protocol}${portPart}`);

  if (summary.sni) {
    lines.push(`- SNI: ${summary.sni}`);
  }
  if (summary.dnsQname) {
    const rcodePart = summary.dnsRcode ? ` (rcode ${summary.dnsRcode})` : '';
    lines.push(`- DNS query: ${summary.dnsQname}${rcodePart}`);
  } else if (summary.dnsRcode) {
    lines.push(`- DNS rcode: ${summary.dnsRcode}`);
  }

  const tlsParts: string[] = [];
  if (summary.tlsVersion) tlsParts.push(`version ${summary.tlsVersion}`);
  if (summary.tlsPosture) tlsParts.push(`posture ${summary.tlsPosture}`);
  if (summary.pqcKeyExchange) tlsParts.push(`PQC kex ${summary.pqcKeyExchange}`);
  if (summary.alpn) tlsParts.push(`ALPN ${summary.alpn}`);
  if (tlsParts.length > 0) {
    lines.push(`- TLS: ${tlsParts.join(', ')}`);
  }
  if (summary.ja4) {
    lines.push(`- JA4: ${summary.ja4}`);
  }
  if (summary.asn || summary.asnOrg) {
    const asnText =
      summary.asn && summary.asnOrg
        ? `${summary.asn} (${summary.asnOrg})`
        : (summary.asn ?? summary.asnOrg);
    lines.push(`- ASN: ${asnText}`);
  }
  lines.push(
    `- Volume: ${summary.packetCount} packets, ${summary.byteCount} bytes`,
  );

  const anomalies: string[] = [];
  if (summary.hasRetransmit || (summary.retransmitCount ?? 0) > 0) {
    anomalies.push(
      summary.retransmitCount
        ? `${summary.retransmitCount} retransmits`
        : 'retransmits',
    );
  }
  if (summary.hasReset || (summary.resetCount ?? 0) > 0) {
    anomalies.push(
      summary.resetCount ? `${summary.resetCount} resets` : 'TCP RST',
    );
  }
  if ((summary.nxdomainCount ?? 0) > 0) {
    anomalies.push(`${summary.nxdomainCount} NXDOMAIN`);
  }
  for (const flag of summary.anomalyFlags) {
    anomalies.push(flag);
  }
  if (anomalies.length > 0) {
    lines.push(`- Anomalies: ${anomalies.join(', ')}`);
  } else {
    const postureStatus =
      summary.tlsPosture === 'pqc' || summary.tlsPosture === 'hybrid'
        ? 'clean, quantum-safe TLS posture (no anomalies observed)'
        : summary.tlsPosture === 'legacy'
          ? 'no packet/flag anomalies observed (legacy TLS posture)'
          : 'clean, no anomalies observed';
    lines.push(`- Status: ${postureStatus}`);
  }

  return lines.join('\n');
}

function sanitizeNonNegInt(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0
    ? Math.floor(value)
    : 0;
}

function sanitizeOptionalCountMap(
  raw: unknown,
  allowedKeys?: ReadonlySet<string>,
): Record<string, number> | undefined {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return undefined;
  }
  const out: Record<string, number> = {};
  let count = 0;
  for (const [k, v] of Object.entries(raw)) {
    if (count >= 16) break;
    const key = k.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 24);
    if (!key) continue;
    if (allowedKeys && !allowedKeys.has(key)) continue;
    if (typeof v === 'number' && Number.isFinite(v) && v >= 0) {
      out[key] = Math.floor(v);
      count++;
    }
  }
  return count > 0 ? out : undefined;
}

function sanitizeStringList(raw: unknown, maxItemLen: number): string[] | undefined {
  if (!Array.isArray(raw)) {
    return undefined;
  }
  const out: string[] = [];
  for (const item of raw) {
    if (out.length >= MAX_TOP_LIST_ITEMS) break;
    if (typeof item !== 'string') continue;
    const cleaned = item
      .replace(/[\u0000-\u001f\u007f]/g, ' ')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, maxItemLen);
    if (cleaned.length > 0) {
      out.push(cleaned);
    }
  }
  return out.length > 0 ? out : undefined;
}

/**
 * Strips any non-allowlisted properties from a {@link CaptureSummary} before
 * it can enter worker prompts or fallback formatters.
 */
export function sanitizeCaptureSummary(
  raw: CaptureSummary | undefined,
): CaptureSummary | undefined {
  if (!raw || typeof raw !== 'object') {
    return undefined;
  }
  const protocolCounts = sanitizeOptionalCountMap(raw.protocolCounts);
  const postureCounts = sanitizeOptionalCountMap(
    raw.postureCounts,
    new Set(['pqc', 'hybrid', 'classical', 'legacy', 'unknown']),
  ) as CaptureSummary['postureCounts'] | undefined;
  const anomalyCounts = sanitizeOptionalCountMap(
    raw.anomalyCounts,
    new Set(['retransmitSessions', 'resetSessions', 'nxdomainSessions']),
  ) as CaptureSummary['anomalyCounts'] | undefined;
  const topSni = sanitizeStringList(raw.topSni, 128);
  const topAsns = sanitizeStringList(raw.topAsns, 64);

  return {
    totalPackets: sanitizeNonNegInt(raw.totalPackets),
    totalBytes: sanitizeNonNegInt(raw.totalBytes),
    sessionCount: sanitizeNonNegInt(raw.sessionCount),
    ...(protocolCounts ? { protocolCounts } : {}),
    ...(postureCounts ? { postureCounts } : {}),
    ...(anomalyCounts ? { anomalyCounts } : {}),
    ...(topSni ? { topSni } : {}),
    ...(topAsns ? { topAsns } : {}),
  };
}

function formatCaptureSummaryBullets(capture: CaptureSummary): string {
  const lines: string[] = [
    `- Capture totals: ${capture.sessionCount} sessions, ${capture.totalPackets} packets, ${capture.totalBytes} bytes`,
  ];
  if (capture.protocolCounts) {
    const entries = Object.entries(capture.protocolCounts)
      .map(([k, v]) => `${k}=${v}`)
      .join(', ');
    if (entries) lines.push(`- Protocols: ${entries}`);
  }
  if (capture.postureCounts) {
    const entries = Object.entries(capture.postureCounts)
      .filter(([, v]) => typeof v === 'number' && v > 0)
      .map(([k, v]) => `${k}=${v}`)
      .join(', ');
    if (entries) lines.push(`- TLS postures: ${entries}`);
  }
  if (capture.anomalyCounts) {
    const entries = Object.entries(capture.anomalyCounts)
      .filter(([, v]) => typeof v === 'number' && v > 0)
      .map(([k, v]) => `${k}=${v}`)
      .join(', ');
    if (entries) lines.push(`- Capture anomalies: ${entries}`);
  }
  if (capture.topSni && capture.topSni.length > 0) {
    lines.push(`- Top SNI: ${capture.topSni.join(', ')}`);
  }
  if (capture.topAsns && capture.topAsns.length > 0) {
    lines.push(`- Top ASNs: ${capture.topAsns.join(', ')}`);
  }
  return lines.join('\n');
}

/** Builds the compact plain-text analyst chat prompt from an allowlist-only {@link SessionSummary}. */
export function buildSessionPromptMessages(
  summary: SessionSummary,
): ChatMessage[] {
  return [
    { role: 'system', content: ANALYST_SYSTEM_PROMPT },
    {
      role: 'user',
      content: `Session facts:\n${formatSessionFactsBullets(summary)}\n\nWrite a 2-3 sentence security analyst brief.`,
    },
  ];
}

/** Builds the compact Q&A chat prompt from allowlisted session and optional capture summaries. */
export function buildAskPromptMessages(
  question: string,
  summary: SessionSummary,
  captureSummary?: CaptureSummary,
): ChatMessage[] {
  const cleanQuestion = question
    .replace(/[\u0000-\u001f\u007f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, MAX_QUESTION_LENGTH);
  const safeCapture = sanitizeCaptureSummary(captureSummary);
  const sections = [`Session facts:\n${formatSessionFactsBullets(summary)}`];
  if (safeCapture) {
    sections.push(`Capture context:\n${formatCaptureSummaryBullets(safeCapture)}`);
  }
  sections.push(`Question: ${cleanQuestion}`);
  return [
    { role: 'system', content: ASK_SYSTEM_PROMPT },
    { role: 'user', content: sections.join('\n\n') },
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

const UNGROUNDED_THREAT_CLAIM_RE =
  /\b(compromised|malicious|breached|malware|backdoor)\b/gi;
const CLAUSE_NEGATION_RE =
  /\b(?:no|not|never|neither|nor|none|nothing|without|cannot)\b|\b[a-z]+n't\b/i;
const CLAUSE_BOUNDARY_RE =
  /\.(?=\s|$)|[!?;:\n]|\b(?:but|however|yet|though)\b/gi;

function hasUngroundedThreatClaim(explanation: string): boolean {
  UNGROUNDED_THREAT_CLAIM_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = UNGROUNDED_THREAT_CLAIM_RE.exec(explanation)) !== null) {
    const before = explanation.slice(0, match.index);
    CLAUSE_BOUNDARY_RE.lastIndex = 0;
    let boundaryEnd = 0;
    let boundaryMatch: RegExpExecArray | null;
    while ((boundaryMatch = CLAUSE_BOUNDARY_RE.exec(before)) !== null) {
      boundaryEnd = boundaryMatch.index + boundaryMatch[0].length;
    }
    const clausePrefix = before.slice(boundaryEnd);
    if (!CLAUSE_NEGATION_RE.test(clausePrefix)) {
      return true;
    }
  }
  return false;
}

/**
 * Checks whether plain-text or JSON prose references at least one concrete
 * allowlisted fact from {@link SessionSummary} (or optional {@link CaptureSummary}),
 * and rejects ungrounded threat/compromise claims on clean non-legacy sessions.
 */
export function hasGroundedExplanation(
  explanation: string,
  summary: SessionSummary,
  captureSummary?: CaptureSummary,
): boolean {
  if (
    summary.anomalyFlags.length === 0 &&
    summary.tlsPosture !== 'legacy' &&
    hasUngroundedThreatClaim(explanation)
  ) {
    return false;
  }

  const lower = explanation.toLowerCase();
  const specificTokens: string[] = [];
  const genericTokens: string[] = [];

  const pushStr = (target: string[], val: string | undefined): void => {
    if (val && val.trim().length > 0) {
      target.push(val.trim().toLowerCase());
    }
  };

  pushStr(specificTokens, summary.sni);
  pushStr(specificTokens, summary.pqcKeyExchange);
  pushStr(specificTokens, summary.dnsQname);
  pushStr(specificTokens, summary.ja4);
  pushStr(specificTokens, summary.asn);
  pushStr(specificTokens, summary.asnOrg);

  if (summary.srcPort !== undefined) {
    specificTokens.push(String(summary.srcPort));
  }
  if (summary.dstPort !== undefined) {
    specificTokens.push(String(summary.dstPort));
  }
  if (summary.packetCount > 0) {
    specificTokens.push(String(summary.packetCount));
  }
  if (summary.byteCount > 0) {
    specificTokens.push(String(summary.byteCount));
  }

  pushStr(genericTokens, summary.dnsRcode);
  pushStr(genericTokens, summary.alpn);

  if (summary.tlsVersion) {
    const ver = summary.tlsVersion.trim().toLowerCase();
    genericTokens.push(ver);
    const numMatch = ver.match(/\d+\.\d+/);
    if (numMatch) {
      genericTokens.push(numMatch[0]);
    }
  }
  if (summary.tlsPosture && summary.tlsPosture !== 'unknown') {
    genericTokens.push(summary.tlsPosture.toLowerCase());
  }
  if (summary.protocol && summary.protocol !== 'unknown') {
    genericTokens.push(summary.protocol.toLowerCase());
  }
  if (summary.sessionId && summary.sessionId !== 'unknown-session') {
    genericTokens.push(summary.sessionId.toLowerCase());
  }
  if (summary.retransmitCount !== undefined && summary.retransmitCount > 0) {
    genericTokens.push(String(summary.retransmitCount));
  }
  if (summary.resetCount !== undefined && summary.resetCount > 0) {
    genericTokens.push(String(summary.resetCount));
  }
  if (summary.nxdomainCount !== undefined && summary.nxdomainCount > 0) {
    genericTokens.push(String(summary.nxdomainCount));
  }

  const safeCapture = sanitizeCaptureSummary(captureSummary);
  if (safeCapture) {
    if (safeCapture.totalPackets > 0) {
      specificTokens.push(String(safeCapture.totalPackets));
    }
    if (safeCapture.sessionCount > 0) {
      specificTokens.push(String(safeCapture.sessionCount));
    }
    if (safeCapture.topSni) {
      for (const sni of safeCapture.topSni) {
        specificTokens.push(sni.toLowerCase());
      }
    }
    if (safeCapture.topAsns) {
      for (const asn of safeCapture.topAsns) {
        specificTokens.push(asn.toLowerCase());
      }
    }
    if (safeCapture.totalBytes > 0) {
      genericTokens.push(String(safeCapture.totalBytes));
    }
    if (safeCapture.protocolCounts) {
      for (const proto of Object.keys(safeCapture.protocolCounts)) {
        genericTokens.push(proto.toLowerCase());
      }
    }
  }

  if (specificTokens.length > 0) {
    return specificTokens.some((token) => lower.includes(token));
  }
  return genericTokens.some((token) => lower.includes(token));
}

/**
 * Detects SmolLM2-135M decoding repetition loops: returns `true` if `>= 4`
 * consecutive identical words appear, if any normalized 3-word n-gram occurs
 * `>= 3` times, or if any normalized sentence/clause (with at least 3 words)
 * occurs `>= 2` times.
 */
export function hasRepetitionLoop(text: string): boolean {
  const words = text
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, ' ')
    .trim()
    .split(/\s+/)
    .filter(Boolean);

  let consecutive = 1;
  for (let i = 1; i < words.length; i++) {
    if (words[i] === words[i - 1]) {
      consecutive += 1;
      if (consecutive >= 4) {
        return true;
      }
    } else {
      consecutive = 1;
    }
  }

  if (words.length >= 9) {
    const ngramCounts = new Map<string, number>();
    for (let i = 0; i <= words.length - 3; i++) {
      const gram = `${words[i]!} ${words[i + 1]!} ${words[i + 2]!}`;
      const next = (ngramCounts.get(gram) ?? 0) + 1;
      if (next >= 3) {
        return true;
      }
      ngramCounts.set(gram, next);
    }
  }

  const clauses = text.split(/\.(?=\s|$)|[!?\n;]+|(?:^|\s)-\s+/);
  const clauseCounts = new Map<string, number>();
  for (const clause of clauses) {
    const clauseWords = clause
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, ' ')
      .trim()
      .split(/\s+/)
      .filter(Boolean);
    if (clauseWords.length < 3) {
      continue;
    }
    const normalized = clauseWords.join(' ');
    const next = (clauseCounts.get(normalized) ?? 0) + 1;
    if (next >= 2) {
      return true;
    }
    clauseCounts.set(normalized, next);
  }

  return false;
}

const THINK_BLOCK_RE = /<think\b[^>]*>[\s\S]*?<\/think>/gi;
const UNCLOSED_THINK_RE = /<think\b[^>]*>[\s\S]*$/gi;
const CODE_FENCE_RE = /```[a-zA-Z0-9_-]*\s*([\s\S]*?)```/g;
const MALFORMED_JSON_FRAGMENT_RE =
  /[{}]|\b(?:"category"|"explanation"|"filterChip"|"confidence")\s*:/;
const PROMPT_ECHO_PATTERNS: readonly RegExp[] = [
  /you are a (?:concise )?network security/i,
  /write (?:a (?:concise )?2[–-]3 sentence|2 short factual)/i,
  /answer in (?:1[–-]3|2 short)/i,
  /(?:base every claim strictly on|use only) the provided facts/i,
  /do not invent attacks/i,
  /do not output json, markdown/i,
  /privacy-sanitized sessionsummary/i,
  /^\s*session facts:\s*/i,
  /^\s*capture context:\s*/i,
  /-\s*protocol:\s*.*-\s*volume:/is,
];

function stripProseBoilerplate(rawText: string): string {
  let text = rawText
    .replace(THINK_BLOCK_RE, ' ')
    .replace(UNCLOSED_THINK_RE, ' ')
    .replace(CODE_FENCE_RE, ' $1 ')
    .replace(/```+/g, ' ');

  // Strip common markdown headings/emphasis and leading analyst labels.
  text = text
    .replace(/^\s*#{1,6}\s+/gm, '')
    .replace(/\*\*([^*]+)\*\*/g, '$1')
    .replace(/__([^_]+)__/g, '$1')
    .replace(
      /^\s*(?:security analyst brief|analyst brief|brief|summary|analysis|answer)\s*:\s*/i,
      '',
    )
    .replace(/\s+/g, ' ')
    .trim();

  return text;
}

function cleanAndValidatePlainTextProse(
  rawText: string,
  summary: SessionSummary,
  captureSummary?: CaptureSummary,
): string | null {
  if (MALFORMED_JSON_FRAGMENT_RE.test(rawText)) {
    return null;
  }

  const cleaned = stripProseBoilerplate(rawText);
  if (!cleaned) {
    return null;
  }

  if (MALFORMED_JSON_FRAGMENT_RE.test(cleaned)) {
    return null;
  }

  if (PROMPT_ECHO_PATTERNS.some((re) => re.test(cleaned))) {
    return null;
  }

  if (hasRepetitionLoop(cleaned)) {
    return null;
  }

  if (!hasGroundedExplanation(cleaned, summary, captureSummary)) {
    return null;
  }

  return cleaned.length > MAX_EXPLANATION_LENGTH
    ? cleaned.slice(0, MAX_EXPLANATION_LENGTH).trimEnd()
    : cleaned;
}

/**
 * Parses raw LLM text generation output into a validated {@link SessionInsight}.
 * Supports both structured JSON (preserving strict category, explanation, and
 * filter-chip validation) and plain-text analyst prose (combining validated
 * grounded prose with `classifySessionHeuristic(summary)`'s authoritative
 * `category` and `filterChip`). Returns `null` if output is empty, malformed,
 * a prompt echo, contradictory, or ungrounded.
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

  const source: InsightSource =
    backend === 'webgpu' ? 'local-llm-webgpu' : 'local-llm-wasm';

  const parsed = extractJsonObject(text);
  if (parsed) {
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
    if (
      !explanation ||
      hasRepetitionLoop(explanation) ||
      !hasGroundedExplanation(explanation, summary)
    ) {
      return null;
    }

    const filterChip = parseValidatedFilterChip(parsed.filterChip, summary);
    if (!filterChip) {
      return null;
    }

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

  const prose = cleanAndValidatePlainTextProse(text, summary);
  if (!prose) {
    return null;
  }

  const heuristic = classifySessionHeuristic(summary);
  return {
    category: heuristic.category,
    explanation: prose,
    source,
    filterChip: heuristic.filterChip,
    ...(heuristic.confidence !== undefined
      ? { confidence: heuristic.confidence }
      : {}),
  };
}

/**
 * Produces a deterministic, grounded plain-English answer for interactive Q&A
 * when the local LLM is uninitialized, times out, or produces ungrounded output.
 */
export function buildDeterministicAskAnswer(
  question: string,
  summary: SessionSummary,
  captureSummary?: CaptureSummary,
): string {
  const insight = classifySessionHeuristic(summary);
  const parts: string[] = [
    `[${insight.category}] ${insight.explanation}`,
  ];

  const safeCapture = sanitizeCaptureSummary(captureSummary);
  if (safeCapture) {
    const qLower = question.toLowerCase();
    const asksCapture =
      /capture|overall|total|all sessions|other|pcap|posture|protocol/.test(
        qLower,
      );
    if (asksCapture || parts[0]!.length < 320) {
      const postureSummary = safeCapture.postureCounts
        ? Object.entries(safeCapture.postureCounts)
            .filter(([, v]) => typeof v === 'number' && v > 0)
            .map(([k, v]) => `${k}=${v}`)
            .join(', ')
        : '';
      const captureLine = `Capture context: ${safeCapture.sessionCount} sessions, ${safeCapture.totalPackets} packets (${safeCapture.totalBytes} bytes)${postureSummary ? `, TLS postures: ${postureSummary}` : ''}.`;
      parts.push(captureLine);
    }
  }

  const combined = parts.join(' ');
  return combined.length > MAX_EXPLANATION_LENGTH
    ? combined.slice(0, MAX_EXPLANATION_LENGTH).trimEnd()
    : combined;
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
    const startedAt = Date.now();
    if (!generator || !activeBackend) {
      const fallbackReason = 'Local AI model is not initialized.';
      postResponse({
        type: 'infer_result',
        requestId,
        insight: {
          ...classifySessionHeuristic(summary),
          durationMs: 0,
          fallbackReason,
        },
        fallbackUsed: true,
        durationMs: 0,
        error: fallbackReason,
      });
      return;
    }

    const backend = activeBackend;
    postResponse({ type: 'state', state: 'inferring', backend, error: null });

    try {
      const messages = buildSessionPromptMessages(summary);
      const output = await withTimeout(
        generator(messages, {
          max_new_tokens: ANALYST_MAX_NEW_TOKENS,
          do_sample: false,
          temperature: 0,
          return_full_text: false,
          repetition_penalty: 1.25,
          no_repeat_ngram_size: 3,
        }),
        timeoutMs,
      );

      const durationMs = Math.max(0, Date.now() - startedAt);
      const insight = parseModelInsightResponse(output, summary, backend);
      if (insight) {
        postResponse({ type: 'state', state: 'ready', backend, error: null });
        postResponse({
          type: 'infer_result',
          requestId,
          insight: { ...insight, durationMs },
          fallbackUsed: false,
          durationMs,
        });
        return;
      }

      const fallbackReason =
        'Malformed or ungrounded model output; fell back to deterministic heuristic.';
      postResponse({ type: 'state', state: 'ready', backend, error: null });
      postResponse({
        type: 'infer_result',
        requestId,
        insight: {
          ...classifySessionHeuristic(summary),
          durationMs,
          fallbackReason,
        },
        fallbackUsed: true,
        durationMs,
        error: fallbackReason,
      });
    } catch (err) {
      const durationMs = Math.max(0, Date.now() - startedAt);
      const message = err instanceof Error ? err.message : String(err);
      postResponse({ type: 'state', state: 'ready', backend, error: null });
      postResponse({
        type: 'infer_result',
        requestId,
        insight: {
          ...classifySessionHeuristic(summary),
          durationMs,
          fallbackReason: message,
        },
        fallbackUsed: true,
        durationMs,
        error: message,
      });
    }
  }

  async function handleAsk(
    requestId: string,
    question: string,
    summary: SessionSummary,
    captureSummary?: CaptureSummary,
    timeoutMs: number = DEFAULT_INFER_TIMEOUT_MS,
  ): Promise<void> {
    const startedAt = Date.now();
    if (!generator || !activeBackend) {
      const result: LocalAiAskResult = {
        answer: buildDeterministicAskAnswer(question, summary, captureSummary),
        source: 'heuristic',
        durationMs: 0,
        fallbackUsed: true,
        error: 'Local AI model is not initialized.',
      };
      postResponse({ type: 'ask_result', requestId, result });
      return;
    }

    const backend = activeBackend;
    const source: InsightSource =
      backend === 'webgpu' ? 'local-llm-webgpu' : 'local-llm-wasm';
    postResponse({ type: 'state', state: 'inferring', backend, error: null });

    try {
      const messages = buildAskPromptMessages(
        question,
        summary,
        captureSummary,
      );
      const output = await withTimeout(
        generator(messages, {
          max_new_tokens: ANALYST_MAX_NEW_TOKENS,
          do_sample: false,
          temperature: 0,
          return_full_text: false,
          repetition_penalty: 1.25,
          no_repeat_ngram_size: 3,
        }),
        timeoutMs,
      );

      const durationMs = Math.max(0, Date.now() - startedAt);
      const rawText = extractGeneratedText(output);
      const answer = rawText
        ? cleanAndValidatePlainTextProse(rawText, summary, captureSummary)
        : null;

      postResponse({ type: 'state', state: 'ready', backend, error: null });
      if (answer) {
        postResponse({
          type: 'ask_result',
          requestId,
          result: {
            answer,
            source,
            durationMs,
            fallbackUsed: false,
          },
        });
        return;
      }

      postResponse({
        type: 'ask_result',
        requestId,
        result: {
          answer: buildDeterministicAskAnswer(
            question,
            summary,
            captureSummary,
          ),
          source: 'heuristic',
          durationMs,
          fallbackUsed: true,
          error:
            'Model answer failed grounding validation; fell back to deterministic answer.',
        },
      });
    } catch (err) {
      const durationMs = Math.max(0, Date.now() - startedAt);
      const message = err instanceof Error ? err.message : String(err);
      postResponse({ type: 'state', state: 'ready', backend, error: null });
      postResponse({
        type: 'ask_result',
        requestId,
        result: {
          answer: buildDeterministicAskAnswer(
            question,
            summary,
            captureSummary,
          ),
          source: 'heuristic',
          durationMs,
          fallbackUsed: true,
          error: message,
        },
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
      case 'ask':
        await handleAsk(
          req.requestId,
          req.question,
          req.summary,
          req.captureSummary,
          req.timeoutMs,
        );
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
