import { describe, expect, it } from 'vitest';
import {
  AsnResolver,
  AsnTrie,
  BUILTIN_ASN_ENTRIES,
  createBuiltinAsnTrie,
  importAsnTable,
  matchCidr,
  parseCidr,
  parseIp,
  rangeToCidrs,
} from './index.ts';

describe('cidr: parseIp, parseCidr, matchCidr, rangeToCidrs', () => {
  it('parses valid IPv4 addresses and rejects malformed ones', () => {
    expect(parseIp('0.0.0.0')?.canonical).toBe('0.0.0.0');
    expect(parseIp('255.255.255.255')?.canonical).toBe('255.255.255.255');
    expect(parseIp('192.0.2.42')).toEqual({
      version: 4,
      value: 0xc000022an,
      canonical: '192.0.2.42',
    });

    const malformed = [
      '',
      ' 1.2.3.4',
      '1.2.3.4 ',
      '1.2.3',
      '1.2.3.4.5',
      '256.0.0.1',
      '01.2.3.4',
      '-1.2.3.4',
      '1.2.3.4/24',
      'not-an-ip',
    ];
    for (const bad of malformed) {
      expect(parseIp(bad)).toBeNull();
    }
  });

  it('parses compressed, full, and IPv4-mapped IPv6 addresses into RFC 5952 canonical form', () => {
    expect(parseIp('::')?.canonical).toBe('::');
    expect(parseIp('::1')?.canonical).toBe('::1');
    expect(parseIp('FE80::0001')?.canonical).toBe('fe80::1');
    expect(parseIp('2001:0db8:0000:0000:0000:0000:0000:0001')?.canonical).toBe('2001:db8::1');
    expect(parseIp('::ffff:192.0.2.128')?.canonical).toBe('::ffff:c000:280');

    const malformed = [
      ':::',
      '2001::db8::1',
      ':1',
      '1:',
      '1:2:3:4:5:6:7',
      '1:2:3:4:5:6:7:8:9',
      '1:2:3:4:5:6:7::8',
      'fe80::1%eth0',
      'gggg::1',
      '192.0.2.1::1',
    ];
    for (const bad of malformed) {
      expect(parseIp(bad)).toBeNull();
    }
  });

  it('parses CIDRs, masks host bits, and matches IPs deterministically', () => {
    const v4 = parseCidr('192.168.1.77/24');
    expect(v4?.canonical).toBe('192.168.1.0/24');
    expect(matchCidr('192.168.1.255', v4!)).toBe(true);
    expect(matchCidr('192.168.2.1', v4!)).toBe(false);

    const v6 = parseCidr('2001:db8:abcd::1234/32');
    expect(v6?.canonical).toBe('2001:db8::/32');
    expect(matchCidr('2001:db8:ffff::1', v6!)).toBe(true);
    expect(matchCidr('2001:db9::1', v6!)).toBe(false);

    expect(matchCidr('10.0.0.1', '0.0.0.0/0')).toBe(true);
    expect(matchCidr('2001:db8::1', '::/0')).toBe(true);
    expect(matchCidr('10.0.0.1', '::/0')).toBe(false);
    expect(matchCidr('invalid', '10.0.0.0/8')).toBe(false);

    for (const bad of ['10.0.0.1', '10.0.0.0/33', '10.0.0.0/-1', '10.0.0.0/08', '::/129', '10.0.0.0/8/1']) {
      expect(parseCidr(bad)).toBeNull();
    }
  });

  it('decomposes IP ranges into minimal covering CIDRs', () => {
    const cidrs = rangeToCidrs(parseIp('192.0.2.0')!, parseIp('192.0.2.5')!);
    expect(cidrs.map((c) => c.canonical)).toEqual(['192.0.2.0/30', '192.0.2.4/31']);

    const reversed = rangeToCidrs(parseIp('192.0.2.10')!, parseIp('192.0.2.5')!);
    expect(reversed).toEqual([]);
  });
});

describe('AsnTrie longest-prefix match and immutability', () => {
  it('enforces longest-prefix precedence across overlapping IPv4 and IPv6 prefixes', () => {
    const trie = new AsnTrie();
    expect(trie.insert('0.0.0.0/0', { asn: null, org: 'Default v4', networkClass: 'RESERVED' })).toBe(true);
    expect(trie.insert('10.0.0.0/8', { asn: null, org: 'Outer 8', networkClass: 'RFC1918' })).toBe(true);
    expect(trie.insert('10.20.0.0/16', { asn: 'AS64512', org: 'Mid 16', networkClass: 'RFC1918' })).toBe(true);
    expect(trie.insert('10.20.30.0/24', { asn: 'AS64513', org: 'Inner 24', networkClass: 'RFC1918' })).toBe(true);
    expect(trie.insert('10.20.30.40/32', { asn: 'AS64514', org: 'Host 32', networkClass: 'RFC1918' })).toBe(true);

    expect(trie.lookup('10.20.30.40')).toEqual({
      asn: 'AS64514',
      org: 'Host 32',
      networkClass: 'RFC1918',
      prefix: '10.20.30.40/32',
    });
    expect(trie.lookup('10.20.30.41')?.prefix).toBe('10.20.30.0/24');
    expect(trie.lookup('10.20.99.1')?.prefix).toBe('10.20.0.0/16');
    expect(trie.lookup('10.99.0.1')?.prefix).toBe('10.0.0.0/8');
    expect(trie.lookup('198.51.100.1')?.prefix).toBe('0.0.0.0/0');

    // Insert more-specific first, then less-specific, plus sibling split.
    expect(trie.insert('2001:db8:1:2::/64', { asn: 'AS65001', org: 'Leaf64', networkClass: 'RESERVED' })).toBe(true);
    expect(trie.insert('2001:db8::/32', { asn: 'AS65000', org: 'Parent32', networkClass: 'RESERVED' })).toBe(true);
    expect(trie.insert('2001:db8:1:3::/64', { asn: 'AS65002', org: 'Sibling64', networkClass: 'RESERVED' })).toBe(true);

    expect(trie.lookup('2001:db8:1:2::1')?.asn).toBe('AS65001');
    expect(trie.lookup('2001:db8:1:3::1')?.asn).toBe('AS65002');
    expect(trie.lookup('2001:db8:9::1')?.asn).toBe('AS65000');
    expect(trie.lookup('not-an-ip')).toBeNull();
  });

  it('clones cleanly without sharing mutable state', () => {
    const base = new AsnTrie();
    base.insert('192.0.2.0/24', { asn: 'AS64500', org: 'Base', networkClass: 'PUBLIC' });

    const copy = base.clone();
    copy.insert('192.0.2.128/25', { asn: 'AS64501', org: 'Override', networkClass: 'PUBLIC' });

    expect(base.size).toBe(1);
    expect(copy.size).toBe(2);
    expect(base.lookup('192.0.2.200')?.asn).toBe('AS64500');
    expect(copy.lookup('192.0.2.200')?.asn).toBe('AS64501');
  });
});

describe('builtinTable and AsnResolver', () => {
  it('classifies special-use ranges and major public ASNs offline', () => {
    const resolver = new AsnResolver();

    expect(resolver.lookup('10.1.2.3')?.networkClass).toBe('RFC1918');
    expect(resolver.lookup('172.16.5.4')?.networkClass).toBe('RFC1918');
    expect(resolver.lookup('192.168.10.20')?.networkClass).toBe('RFC1918');
    expect(resolver.lookup('100.100.100.100')?.networkClass).toBe('CGNAT');
    expect(resolver.lookup('169.254.169.254')?.networkClass).toBe('LINK_LOCAL');
    expect(resolver.lookup('fe80::1')?.networkClass).toBe('LINK_LOCAL');
    expect(resolver.lookup('127.0.0.1')?.networkClass).toBe('LOOPBACK');
    expect(resolver.lookup('::1')?.networkClass).toBe('LOOPBACK');
    expect(resolver.lookup('2001:db8::1')?.networkClass).toBe('RESERVED');

    expect(resolver.lookup('1.1.1.1')?.asn).toBe('AS13335');
    expect(resolver.lookup('2606:4700::1111')?.asn).toBe('AS13335');
    expect(resolver.lookup('8.8.8.8')?.asn).toBe('AS15169');
    expect(resolver.lookup('2001:4860::8888')?.asn).toBe('AS15169');
    expect(resolver.lookup('3.5.0.1')?.asn).toBe('AS16509');
    expect(resolver.lookup('151.101.1.69')?.asn).toBe('AS54113');
    expect(resolver.lookup('23.32.10.10')?.asn).toBe('AS20940');
    expect(resolver.lookup('140.82.112.4')?.asn).toBe('AS36459');
    expect(resolver.lookup('20.1.2.3')?.asn).toBe('AS8075');
    expect(resolver.lookup('9.9.9.9')?.asn).toBe('AS19281');
    expect(resolver.lookup('2620:fe::fe')?.asn).toBe('AS19281');

    expect(Object.isFrozen(BUILTIN_ASN_ENTRIES)).toBe(true);
    expect(Object.isFrozen(BUILTIN_ASN_ENTRIES[0])).toBe(true);
  });

  it('overlays imported tables without mutating the built-in table and supports reset()', () => {
    const builtin = createBuiltinAsnTrie();
    const initialSize = builtin.size;
    const resolver = new AsnResolver(builtin);

    const res = resolver.importTable('1.1.1.0/24,AS64599,"Custom Override, LLC"\n');
    expect(res.importedCount).toBe(1);
    expect(res.skippedCount).toBe(0);
    expect(resolver.lookup('1.1.1.1')).toEqual({
      asn: 'AS64599',
      org: 'Custom Override, LLC',
      networkClass: 'PUBLIC',
      prefix: '1.1.1.0/24',
    });

    // Built-in trie passed to constructor was never mutated.
    expect(builtin.size).toBe(initialSize);
    expect(builtin.lookup('1.1.1.1')?.asn).toBe('AS13335');

    resolver.reset();
    expect(resolver.lookup('1.1.1.1')?.asn).toBe('AS13335');
  });
});

describe('importAsnTable CSV/TSV edge cases', () => {
  it('parses CSV/TSV with headers, comments, quoted fields, and startIp-endIp ranges', () => {
    const input = [
      '# Local ASN override file',
      '// Another comment',
      'cidr,asn,org',
      '198.51.100.0/24,64512,"Example, Inc."',
      '192.0.2.0\t192.0.2.3\tAS64513\tRange Corp',
      '2001:db8:10::/48,-,Private Lab,RESERVED',
    ].join('\n');

    const res = importAsnTable(input);
    expect(res.importedCount).toBe(3);
    expect(res.skippedCount).toBe(0);
    expect(res.truncated).toBe(false);
    expect(res.trie.lookup('198.51.100.42')).toEqual({
      asn: 'AS64512',
      org: 'Example, Inc.',
      networkClass: 'PUBLIC',
      prefix: '198.51.100.0/24',
    });
    expect(res.trie.lookup('192.0.2.2')?.asn).toBe('AS64513');
    expect(res.trie.lookup('2001:db8:10::1')).toEqual({
      asn: null,
      org: 'Private Lab',
      networkClass: 'RESERVED',
      prefix: '2001:db8:10::/48',
    });
  });

  it('collects structured diagnostics for malformed rows and enforces bounds', () => {
    const input = [
      'only_two_cols,AS1',
      '999.999.999.999/24,AS1,Bad CIDR',
      '10.0.0.5,10.0.0.1,AS1,Reversed Range',
      '10.0.0.0/24,BAD_ASN,Bad ASN',
      '10.0.0.0/24,AS123,',
      '10.0.0.0/24,AS123,Valid Org,NOT_A_CLASS',
      '10.1.0.0/24,AS123,Valid Row',
    ].join('\n');

    const res = importAsnTable(input);
    expect(res.importedCount).toBe(1);
    expect(res.skippedCount).toBe(6);
    expect(res.diagnostics).toHaveLength(6);
    expect(res.trie.lookup('10.1.0.5')?.asn).toBe('AS123');

    const bounded = importAsnTable('1.0.0.0/24,AS1,A\n2.0.0.0/24,AS2,B\n3.0.0.0/24,AS3,C', {
      maxEntries: 2,
    });
    expect(bounded.importedCount).toBe(2);
    expect(bounded.truncated).toBe(true);

    const oversized = importAsnTable('1.0.0.0/24,AS1,A', { maxInputChars: 5 });
    expect(oversized.importedCount).toBe(0);
    expect(oversized.truncated).toBe(true);
    expect(oversized.diagnostics[0]?.reason).toContain('max character limit');
  });
});
