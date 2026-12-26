import { describe, expect, it } from 'vitest';
import { AsnResolver } from '../asn/index.ts';
import {
  compileFilter,
  FILTER_FIELDS,
  getFilterSuggestions,
  MAX_FILTER_LENGTH,
  MAX_FILTER_TOKENS,
  MAX_PARSER_DEPTH,
  parseFilter,
  PROTOCOL_VALUES,
  TLS_POSTURE_VALUES,
  type FilterableRecord,
} from './index.ts';

describe('filter schema & empty expressions', () => {
  it('covers all 18 required display-filter fields', () => {
    const names = new Set(FILTER_FIELDS.map((f) => f.name));
    const expected = [
      'session',
      'ip',
      'ip.src',
      'ip.dst',
      'net',
      'asn',
      'asn.org',
      'proto',
      'port',
      'tcp.flags.rst',
      'tcp.retransmit',
      'tls.version',
      'tls.pqc',
      'tls.posture',
      'tls.sni',
      'tls.ja4',
      'dns.qname',
      'dns.rcode',
    ];
    for (const field of expected) {
      expect(names.has(field as (typeof FILTER_FIELDS)[number]['name'])).toBe(true);
    }
    expect(FILTER_FIELDS).toHaveLength(18);
  });

  it('compiles empty and whitespace-only filters to an always-true predicate with zero diagnostics', () => {
    for (const expr of ['', '   ', '\t\n  ']) {
      const parsed = parseFilter(expr);
      expect(parsed.ast).toBeNull();
      expect(parsed.diagnostics).toEqual([]);

      const compiled = compileFilter(expr);
      expect(compiled.ok).toBe(true);
      expect(compiled.diagnostics).toEqual([]);
      expect(compiled.predicate({})).toBe(true);
      expect(compiled.predicate({ proto: 'tcp', port: 443 })).toBe(true);
    }
  });
});

describe('parser precedence, parentheses, and bare flags', () => {
  it('enforces standard precedence (! > && > ||) and parentheses', () => {
    // Without parens: proto == dns || (proto == tcp && port == 443)
    const defaultPrec = compileFilter('proto == dns || proto == tcp && port == 443');
    expect(defaultPrec.ok).toBe(true);
    expect(defaultPrec.predicate({ proto: 'dns', port: 53 })).toBe(true);
    expect(defaultPrec.predicate({ proto: 'tcp', port: 443 })).toBe(true);
    expect(defaultPrec.predicate({ proto: 'tcp', port: 80 })).toBe(false);

    // With parens: (proto == dns || proto == tcp) && port == 443
    const grouped = compileFilter('(proto == dns || proto == tcp) && port == 443');
    expect(grouped.ok).toBe(true);
    expect(grouped.predicate({ proto: 'dns', port: 53 })).toBe(false);
    expect(grouped.predicate({ proto: 'dns', port: 443 })).toBe(true);

    // Unary ! binds tighter than &&
    const negated = compileFilter('!tcp.flags.rst && proto == tcp');
    expect(negated.ok).toBe(true);
    expect(negated.predicate({ proto: 'tcp', tcpFlagsRst: false })).toBe(true);
    expect(negated.predicate({ proto: 'tcp', tcpFlagsRst: true })).toBe(false);
  });

  it('supports bare boolean flag predicates and explicit boolean comparisons', () => {
    const bareRst = compileFilter('tcp.flags.rst || tcp.retransmit');
    expect(bareRst.ok).toBe(true);
    expect(bareRst.predicate({ tcpFlagsRst: true })).toBe(true);
    expect(bareRst.predicate({ tcpRetransmit: true })).toBe(true);
    expect(bareRst.predicate({ tcpFlagsRst: false, tcpRetransmit: false })).toBe(false);

    const explicit = compileFilter('tcp.flags.rst == true && tcp.retransmit != true');
    expect(explicit.ok).toBe(true);
    expect(explicit.predicate({ tcpFlagsRst: true, tcpRetransmit: false })).toBe(true);
    expect(explicit.predicate({ tcpFlagsRst: true, tcpRetransmit: true })).toBe(false);
  });
});

describe('CIDR, IP, and ASN predicates via web/src/asn/', () => {
  it('evaluates ip, ip.src, ip.dst, and net CIDR predicates for IPv4 and IPv6', () => {
    const ipv4Sample: FilterableRecord = {
      ipSrc: '10.24.0.5',
      ipDst: '1.1.1.1',
    };
    const ipv6Sample: FilterableRecord = {
      ipSrc: '2001:0db8:0000:0000:0000:0000:0000:0001',
      ipDst: '2606:4700:4700::1111',
    };

    expect(compileFilter('net == 10.0.0.0/8').predicate(ipv4Sample)).toBe(true);
    expect(compileFilter('net != 192.168.0.0/16').predicate(ipv4Sample)).toBe(true);
    expect(compileFilter('ip.src == 10.24.0.5 && ip.dst == 1.1.1.1').predicate(ipv4Sample)).toBe(true);
    expect(compileFilter('ip == 1.1.1.1').predicate(ipv4Sample)).toBe(true);
    expect(compileFilter('ip == 8.8.8.8').predicate(ipv4Sample)).toBe(false);

    // IPv6 canonicalization via parseIp and CIDR matching via matchCidr
    expect(compileFilter('ip.src == 2001:db8::1').predicate(ipv6Sample)).toBe(true);
    expect(compileFilter('net == 2606:4700:4700::/48').predicate(ipv6Sample)).toBe(true);
  });

  it('delegates asn and asn.org lookups to AsnResolver', () => {
    const resolver = new AsnResolver();
    resolver.importTable('198.51.100.0/24,AS64512,Example Research Net,PUBLIC');

    const cfRecord: FilterableRecord = { ipSrc: '192.168.1.10', ipDst: '1.1.1.1' };
    const customRecord: FilterableRecord = { ipSrc: '198.51.100.42', ipDst: '10.0.0.1' };

    const cfAsn = compileFilter('asn == AS13335', { asnResolver: resolver });
    expect(cfAsn.ok).toBe(true);
    expect(cfAsn.predicate(cfRecord)).toBe(true);
    expect(cfAsn.predicate(customRecord)).toBe(false);

    const cfOrg = compileFilter('asn.org contains "cloudflare"', { asnResolver: resolver });
    expect(cfOrg.ok).toBe(true);
    expect(cfOrg.predicate(cfRecord)).toBe(true);

    const customOrg = compileFilter('asn == 64512 && asn.org contains "research"', {
      asnResolver: resolver,
    });
    expect(customOrg.ok).toBe(true);
    expect(customOrg.predicate(customRecord)).toBe(true);
    expect(customOrg.predicate(cfRecord)).toBe(false);
  });
});

describe('TLS, PQC, DNS, session, and port predicates', () => {
  it('evaluates TLS/PQC, DNS, session, and port fields accurately', () => {
    const tlsRec: FilterableRecord = {
      session: 'sess-42',
      proto: 'tls',
      srcPort: 51234,
      dstPort: 443,
      tlsVersion: 'TLSv1.3',
      tlsPqc: true,
      tlsPosture: 'hybrid',
      tlsSni: 'api.example.com',
      tlsJa4: 't13d1516h2_8daaf6152771_e5627efa2ab1',
    };

    const tlsFilter = compileFilter(
      'session == "sess-42" && proto == tls && port == 443 && tls.version == "TLSv1.3" && tls.pqc && tls.posture == hybrid && tls.sni contains "example.com" && tls.ja4 contains "t13d1516h2"',
    );
    expect(tlsFilter.ok).toBe(true);
    expect(tlsFilter.predicate(tlsRec)).toBe(true);
    expect(tlsFilter.predicate({ ...tlsRec, tlsPosture: 'classical' })).toBe(false);

    const dnsRec: FilterableRecord = {
      proto: 'dns',
      dstPort: 53,
      dnsQname: 'internal.corp.local',
      dnsRcode: 'NXDOMAIN',
    };
    const dnsFilter = compileFilter(
      'proto == dns && dns.qname contains "corp.local" && dns.rcode == NXDOMAIN',
    );
    expect(dnsFilter.ok).toBe(true);
    expect(dnsFilter.predicate(dnsRec)).toBe(true);
    expect(dnsFilter.predicate({ ...dnsRec, dnsRcode: 'NOERROR' })).toBe(false);
  });
});

describe('syntax diagnostics and safety bounds', () => {
  it('reports span-accurate diagnostics and fails closed for malformed expressions', () => {
    const cases: readonly { expr: string; snippet: string }[] = [
      { expr: 'unknown.field == 1', snippet: 'unknown.field' },
      { expr: 'port contains 443', snippet: 'contains' },
      { expr: 'ip == 999.999.999.999', snippet: '999.999.999.999' },
      { expr: 'net == 10.0.0.0/99', snippet: '10.0.0.0/99' },
      { expr: 'proto == gopher', snippet: 'gopher' },
      { expr: 'port == 70000', snippet: '70000' },
      { expr: 'asn == ASnotanumber', snippet: 'ASnotanumber' },
      { expr: 'tls.sni == "unterminated', snippet: '"unterminated' },
      { expr: 'proto = tls', snippet: '=' },
      { expr: '(proto == tls', snippet: 'tls' },
    ];

    for (const { expr, snippet } of cases) {
      const compiled = compileFilter(expr);
      expect(compiled.ok).toBe(false);
      expect(compiled.diagnostics.length).toBeGreaterThan(0);
      expect(compiled.predicate({ proto: 'tls', port: 443 })).toBe(false);

      const first = compiled.diagnostics[0]!;
      expect(first.start).toBeGreaterThanOrEqual(0);
      expect(first.end).toBeGreaterThanOrEqual(first.start);
      expect(first.end).toBeLessThanOrEqual(expr.length);
      if (first.end > first.start) {
        expect(expr.slice(first.start, first.end)).toContain(snippet.slice(0, 1));
      }
    }
  });

  it('bounds recursion depth, token count, and input length without crashing', () => {
    const deepParens = `${'('.repeat(MAX_PARSER_DEPTH + 10)}tcp.flags.rst${')'.repeat(MAX_PARSER_DEPTH + 10)}`;
    const deepResult = parseFilter(deepParens);
    expect(deepResult.ast).toBeNull();
    expect(deepResult.diagnostics.some((d) => d.message.includes('nesting depth'))).toBe(true);

    const manyTokens = Array.from({ length: MAX_FILTER_TOKENS + 10 }, () => 'ip').join(' ');
    const tokenResult = parseFilter(manyTokens);
    expect(tokenResult.ast).toBeNull();
    expect(tokenResult.diagnostics.some((d) => d.message.includes('token count'))).toBe(true);

    const oversized = 'a'.repeat(MAX_FILTER_LENGTH + 50);
    const lenResult = parseFilter(oversized);
    expect(lenResult.ast).toBeNull();
    expect(lenResult.diagnostics.some((d) => d.message.includes('maximum length'))).toBe(true);
  });
});

describe('context-aware autocomplete (getFilterSuggestions)', () => {
  it('suggests fields, operators, protocol enums, TLS PQC posture values, and logical combinators', () => {
    // Empty input -> all fields
    const empty = getFilterSuggestions('');
    expect(empty.length).toBe(FILTER_FIELDS.length);
    expect(empty.every((s) => s.kind === 'field')).toBe(true);

    // Partial field prefix
    const tlsFields = getFilterSuggestions('tls.');
    expect(tlsFields.map((s) => s.label)).toEqual([
      'tls.version',
      'tls.pqc',
      'tls.posture',
      'tls.sni',
      'tls.ja4',
    ]);
    expect(tlsFields[0]!.replaceStart).toBe(0);
    expect(tlsFields[0]!.replaceEnd).toBe(4);

    // Operators for asn.org vs proto
    const asnOrgOps = getFilterSuggestions('asn.org ');
    expect(asnOrgOps.map((s) => s.label)).toEqual(['==', '!=', 'contains']);

    const protoOps = getFilterSuggestions('proto ');
    expect(protoOps.map((s) => s.label)).toEqual(['==', '!=']);

    // Protocol enum values
    const protoVals = getFilterSuggestions('proto == ');
    expect(protoVals.map((s) => s.label)).toEqual([...PROTOCOL_VALUES]);

    const protoFiltered = getFilterSuggestions('proto == q');
    expect(protoFiltered.map((s) => s.label)).toEqual(['quic']);
    expect(protoFiltered[0]!.replaceStart).toBe(9);
    expect(protoFiltered[0]!.replaceEnd).toBe(10);

    // TLS PQC posture values
    const postureVals = getFilterSuggestions('tls.posture == ');
    expect(postureVals.map((s) => s.label)).toEqual([...TLS_POSTURE_VALUES]);

    const postureFiltered = getFilterSuggestions('tls.posture != h');
    expect(postureFiltered.map((s) => s.label)).toEqual(['hybrid']);

    // Bare flag offers operators + logical combinators
    const bareFlagNext = getFilterSuggestions('tcp.flags.rst ');
    expect(bareFlagNext.map((s) => s.label)).toEqual(['==', '!=', '&&', '||']);

    // Complete predicate offers logical combinators, and after && offers fields again
    const afterPredicate = getFilterSuggestions('proto == tls ');
    expect(afterPredicate.map((s) => s.label)).toEqual(['&&', '||']);

    const afterAnd = getFilterSuggestions('proto == tls && dns.');
    expect(afterAnd.map((s) => s.label)).toEqual(['dns.qname', 'dns.rcode']);
  });
});
