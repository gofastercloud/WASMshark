import {
  AsnResolver,
  matchCidr,
  parseCidr,
  parseIp,
  type ParsedCidr,
  type ParsedIp,
} from '../asn/index.ts';
import type { FilterDiagnostic, FilterExpr, FilterOperator } from './ast.ts';
import { parseFilter } from './parser.ts';

/** Packet or session record evaluated by a compiled display filter. */
export interface FilterableRecord {
  readonly session?: string | number;
  readonly ipSrc?: string;
  readonly ipDst?: string;
  readonly proto?: string;
  readonly srcPort?: number;
  readonly dstPort?: number;
  readonly port?: number;
  readonly tcpFlagsRst?: boolean;
  readonly tcpRetransmit?: boolean;
  readonly tlsVersion?: string;
  readonly tlsPqc?: boolean;
  readonly tlsPosture?: string;
  readonly tlsSni?: string;
  readonly tlsJa4?: string;
  readonly dnsQname?: string;
  readonly dnsRcode?: string | number;
  readonly asnSrc?: string;
  readonly asnDst?: string;
  readonly asnOrgSrc?: string;
  readonly asnOrgDst?: string;
}

/** Options for compiling a display-filter expression. */
export interface CompileFilterOptions {
  readonly asnResolver?: AsnResolver;
}

/** Compiled display-filter predicate with parse/compile diagnostics. */
export interface CompiledFilter {
  readonly ok: boolean;
  readonly ast: FilterExpr | null;
  readonly diagnostics: readonly FilterDiagnostic[];
  readonly predicate: (record: FilterableRecord) => boolean;
}

type RecordPredicate = (record: FilterableRecord) => boolean;

function matchString(
  candidate: string | undefined,
  operator: FilterOperator,
  exactTarget: string,
  lowerNeedle: string,
): boolean {
  if (candidate === undefined) {
    return false;
  }
  switch (operator) {
    case '==':
      return candidate === exactTarget;
    case '!=':
      return candidate !== exactTarget;
    case 'contains':
      return candidate.toLowerCase().includes(lowerNeedle);
  }
}

function matchCaseInsensitive(
  candidate: string | number | undefined,
  operator: FilterOperator,
  lowerTarget: string,
): boolean {
  if (candidate === undefined) {
    return false;
  }
  const normalized = String(candidate).toLowerCase();
  if (operator === '==') {
    return normalized === lowerTarget;
  }
  if (operator === '!=') {
    return normalized !== lowerTarget;
  }
  return normalized.includes(lowerTarget);
}

function matchParsedIp(candidate: string | undefined, target: ParsedIp): boolean {
  if (candidate === undefined || candidate.length === 0) {
    return false;
  }
  const parsed = parseIp(candidate);
  return parsed !== null && parsed.version === target.version && parsed.value === target.value;
}

function matchParsedCidr(candidate: string | undefined, target: ParsedCidr): boolean {
  if (candidate === undefined || candidate.length === 0) {
    return false;
  }
  return matchCidr(candidate, target);
}

function normalizeAsn(raw: string): string {
  const trimmed = raw.trim().toUpperCase();
  return trimmed.startsWith('AS') ? trimmed : `AS${trimmed}`;
}

function resolveAsns(
  record: FilterableRecord,
  resolver: AsnResolver,
): readonly (string | null)[] {
  const src =
    record.asnSrc !== undefined
      ? normalizeAsn(record.asnSrc)
      : record.ipSrc
        ? (resolver.lookup(record.ipSrc)?.asn ?? null)
        : null;
  const dst =
    record.asnDst !== undefined
      ? normalizeAsn(record.asnDst)
      : record.ipDst
        ? (resolver.lookup(record.ipDst)?.asn ?? null)
        : null;
  return [src, dst];
}

function resolveAsnOrgs(
  record: FilterableRecord,
  resolver: AsnResolver,
): readonly (string | null)[] {
  const src =
    record.asnOrgSrc !== undefined
      ? record.asnOrgSrc
      : record.ipSrc
        ? (resolver.lookup(record.ipSrc)?.org ?? null)
        : null;
  const dst =
    record.asnOrgDst !== undefined
      ? record.asnOrgDst
      : record.ipDst
        ? (resolver.lookup(record.ipDst)?.org ?? null)
        : null;
  return [src, dst];
}

function compileComparison(
  node: Extract<FilterExpr, { kind: 'comparison' }>,
  resolver: AsnResolver,
): RecordPredicate {
  const { field, operator, value } = node;

  switch (field) {
    case 'session': {
      const target = String(value.value);
      const lowerNeedle = target.toLowerCase();
      return (record) => {
        if (record.session === undefined) {
          return false;
        }
        return matchString(String(record.session), operator, target, lowerNeedle);
      };
    }

    case 'ip': {
      const targetIp = parseIp(String(value.value));
      if (targetIp === null) {
        return () => false;
      }
      const negate = operator === '!=';
      return (record) => {
        const matched =
          matchParsedIp(record.ipSrc, targetIp) || matchParsedIp(record.ipDst, targetIp);
        return negate ? !matched : matched;
      };
    }

    case 'ip.src': {
      const targetIp = parseIp(String(value.value));
      if (targetIp === null) {
        return () => false;
      }
      const negate = operator === '!=';
      return (record) => {
        const matched = matchParsedIp(record.ipSrc, targetIp);
        return negate ? !matched : matched;
      };
    }

    case 'ip.dst': {
      const targetIp = parseIp(String(value.value));
      if (targetIp === null) {
        return () => false;
      }
      const negate = operator === '!=';
      return (record) => {
        const matched = matchParsedIp(record.ipDst, targetIp);
        return negate ? !matched : matched;
      };
    }

    case 'net': {
      const targetCidr = parseCidr(String(value.value));
      if (targetCidr === null) {
        return () => false;
      }
      const negate = operator === '!=';
      return (record) => {
        const matched =
          matchParsedCidr(record.ipSrc, targetCidr) ||
          matchParsedCidr(record.ipDst, targetCidr);
        return negate ? !matched : matched;
      };
    }

    case 'asn': {
      const targetAsn = normalizeAsn(String(value.value));
      const negate = operator === '!=';
      return (record) => {
        const [srcAsn, dstAsn] = resolveAsns(record, resolver);
        const matched = srcAsn === targetAsn || dstAsn === targetAsn;
        return negate ? !matched : matched;
      };
    }

    case 'asn.org': {
      const targetOrg = String(value.value);
      const lowerNeedle = targetOrg.toLowerCase();
      if (operator === '!=') {
        return (record) => {
          const [srcOrg, dstOrg] = resolveAsnOrgs(record, resolver);
          const matchesSrc = srcOrg !== null && srcOrg === targetOrg;
          const matchesDst = dstOrg !== null && dstOrg === targetOrg;
          return !matchesSrc && !matchesDst;
        };
      }
      return (record) => {
        const [srcOrg, dstOrg] = resolveAsnOrgs(record, resolver);
        return (
          (srcOrg !== null && matchString(srcOrg, operator, targetOrg, lowerNeedle)) ||
          (dstOrg !== null && matchString(dstOrg, operator, targetOrg, lowerNeedle))
        );
      };
    }

    case 'proto': {
      const targetProto = String(value.value).toLowerCase();
      return (record) => matchCaseInsensitive(record.proto, operator, targetProto);
    }

    case 'port': {
      const targetPort = Number(value.value);
      const negate = operator === '!=';
      return (record) => {
        const matched =
          record.srcPort === targetPort ||
          record.dstPort === targetPort ||
          record.port === targetPort;
        return negate ? !matched : matched;
      };
    }

    case 'tcp.flags.rst': {
      const expected = Boolean(value.value);
      const negate = operator === '!=';
      return (record) => {
        const actual = Boolean(record.tcpFlagsRst);
        const matched = actual === expected;
        return negate ? !matched : matched;
      };
    }

    case 'tcp.retransmit': {
      const expected = Boolean(value.value);
      const negate = operator === '!=';
      return (record) => {
        const actual = Boolean(record.tcpRetransmit);
        const matched = actual === expected;
        return negate ? !matched : matched;
      };
    }

    case 'tls.pqc': {
      const expected = Boolean(value.value);
      const negate = operator === '!=';
      return (record) => {
        const actual = Boolean(record.tlsPqc);
        const matched = actual === expected;
        return negate ? !matched : matched;
      };
    }

    case 'tls.version': {
      const target = String(value.value);
      const lowerNeedle = target.toLowerCase();
      return (record) => matchString(record.tlsVersion, operator, target, lowerNeedle);
    }

    case 'tls.posture': {
      const targetPosture = String(value.value).toLowerCase();
      return (record) => matchCaseInsensitive(record.tlsPosture, operator, targetPosture);
    }

    case 'tls.sni': {
      const target = String(value.value);
      const lowerNeedle = target.toLowerCase();
      return (record) => matchString(record.tlsSni, operator, target, lowerNeedle);
    }

    case 'tls.ja4': {
      const target = String(value.value);
      const lowerNeedle = target.toLowerCase();
      return (record) => matchString(record.tlsJa4, operator, target, lowerNeedle);
    }

    case 'dns.qname': {
      const target = String(value.value);
      const lowerNeedle = target.toLowerCase();
      return (record) => matchString(record.dnsQname, operator, target, lowerNeedle);
    }

    case 'dns.rcode': {
      const targetRcode = String(value.value).toLowerCase();
      return (record) => matchCaseInsensitive(record.dnsRcode, operator, targetRcode);
    }
  }
}

function compileNode(node: FilterExpr, resolver: AsnResolver): RecordPredicate {
  switch (node.kind) {
    case 'logical': {
      const left = compileNode(node.left, resolver);
      const right = compileNode(node.right, resolver);
      if (node.operator === '&&') {
        return (record) => left(record) && right(record);
      }
      return (record) => left(record) || right(record);
    }

    case 'not': {
      const operand = compileNode(node.operand, resolver);
      return (record) => !operand(record);
    }

    case 'flag': {
      switch (node.field) {
        case 'tcp.flags.rst':
          return (record) => Boolean(record.tcpFlagsRst);
        case 'tcp.retransmit':
          return (record) => Boolean(record.tcpRetransmit);
        case 'tls.pqc':
          return (record) => Boolean(record.tlsPqc);
        default:
          return () => false;
      }
    }

    case 'comparison':
      return compileComparison(node, resolver);
  }
}

/**
 * Compiles a display-filter string into a reusable predicate function.
 * Empty or whitespace-only expressions compile to an always-true predicate.
 * Invalid expressions fail closed with `ok: false` and diagnostics.
 */
//bsq:future-use gofastercloud/wasmshark#4
export function compileFilter(
  input: string,
  options: CompileFilterOptions = {},
): CompiledFilter {
  if (input.trim().length === 0) {
    return {
      ok: true,
      ast: null,
      diagnostics: [],
      predicate: () => true,
    };
  }

  const parsed = parseFilter(input);
  if (parsed.diagnostics.length > 0 || parsed.ast === null) {
    return {
      ok: false,
      ast: null,
      diagnostics: parsed.diagnostics,
      predicate: () => false,
    };
  }

  const resolver = options.asnResolver ?? new AsnResolver();
  const predicate = compileNode(parsed.ast, resolver);

  return {
    ok: true,
    ast: parsed.ast,
    diagnostics: [],
    predicate,
  };
}
