import { AsnTrie, type NetworkClass } from './trie.ts';

export interface BuiltinAsnEntry {
  readonly cidr: string;
  readonly asn: string | null;
  readonly org: string;
  readonly networkClass: NetworkClass;
}

const RAW_BUILTIN_ENTRIES: readonly BuiltinAsnEntry[] = [
  // Loopback
  { cidr: '127.0.0.0/8', asn: null, org: 'Loopback', networkClass: 'LOOPBACK' },
  { cidr: '::1/128', asn: null, org: 'Loopback', networkClass: 'LOOPBACK' },

  // Link-Local
  { cidr: '169.254.0.0/16', asn: null, org: 'Link-Local', networkClass: 'LINK_LOCAL' },
  { cidr: 'fe80::/10', asn: null, org: 'Link-Local', networkClass: 'LINK_LOCAL' },

  // RFC1918 Private
  { cidr: '10.0.0.0/8', asn: null, org: 'RFC1918 Private', networkClass: 'RFC1918' },
  { cidr: '172.16.0.0/12', asn: null, org: 'RFC1918 Private', networkClass: 'RFC1918' },
  { cidr: '192.168.0.0/16', asn: null, org: 'RFC1918 Private', networkClass: 'RFC1918' },

  // CGNAT / Tailnet (RFC 6598)
  { cidr: '100.64.0.0/10', asn: null, org: 'CGNAT / Shared Address Space', networkClass: 'CGNAT' },

  // Reserved / Special-Use / Documentation / Multicast
  { cidr: '0.0.0.0/8', asn: null, org: 'This Network', networkClass: 'RESERVED' },
  { cidr: '192.0.0.0/24', asn: null, org: 'IETF Protocol Assignments', networkClass: 'RESERVED' },
  { cidr: '192.0.2.0/24', asn: null, org: 'TEST-NET-1', networkClass: 'RESERVED' },
  { cidr: '198.18.0.0/15', asn: null, org: 'Benchmarking', networkClass: 'RESERVED' },
  { cidr: '198.51.100.0/24', asn: null, org: 'TEST-NET-2', networkClass: 'RESERVED' },
  { cidr: '203.0.113.0/24', asn: null, org: 'TEST-NET-3', networkClass: 'RESERVED' },
  { cidr: '224.0.0.0/4', asn: null, org: 'Multicast', networkClass: 'RESERVED' },
  { cidr: '240.0.0.0/4', asn: null, org: 'Reserved for Future Use', networkClass: 'RESERVED' },
  { cidr: '::/128', asn: null, org: 'Unspecified', networkClass: 'RESERVED' },
  { cidr: 'fc00::/7', asn: null, org: 'Unique Local Address', networkClass: 'RESERVED' },
  { cidr: '2001:db8::/32', asn: null, org: 'Documentation', networkClass: 'RESERVED' },
  { cidr: 'ff00::/8', asn: null, org: 'Multicast', networkClass: 'RESERVED' },

  // Cloudflare (AS13335)
  { cidr: '1.1.1.0/24', asn: 'AS13335', org: 'Cloudflare, Inc.', networkClass: 'PUBLIC' },
  { cidr: '1.0.0.0/24', asn: 'AS13335', org: 'Cloudflare, Inc.', networkClass: 'PUBLIC' },
  { cidr: '104.16.0.0/12', asn: 'AS13335', org: 'Cloudflare, Inc.', networkClass: 'PUBLIC' },
  { cidr: '172.64.0.0/13', asn: 'AS13335', org: 'Cloudflare, Inc.', networkClass: 'PUBLIC' },
  { cidr: '162.158.0.0/15', asn: 'AS13335', org: 'Cloudflare, Inc.', networkClass: 'PUBLIC' },
  { cidr: '2606:4700::/32', asn: 'AS13335', org: 'Cloudflare, Inc.', networkClass: 'PUBLIC' },
  { cidr: '2400:cb00::/32', asn: 'AS13335', org: 'Cloudflare, Inc.', networkClass: 'PUBLIC' },

  // Google (AS15169)
  { cidr: '8.8.8.0/24', asn: 'AS15169', org: 'Google LLC', networkClass: 'PUBLIC' },
  { cidr: '8.8.4.0/24', asn: 'AS15169', org: 'Google LLC', networkClass: 'PUBLIC' },
  { cidr: '142.250.0.0/15', asn: 'AS15169', org: 'Google LLC', networkClass: 'PUBLIC' },
  { cidr: '172.217.0.0/16', asn: 'AS15169', org: 'Google LLC', networkClass: 'PUBLIC' },
  { cidr: '216.58.192.0/19', asn: 'AS15169', org: 'Google LLC', networkClass: 'PUBLIC' },
  { cidr: '2001:4860::/32', asn: 'AS15169', org: 'Google LLC', networkClass: 'PUBLIC' },
  { cidr: '2607:f8b0::/32', asn: 'AS15169', org: 'Google LLC', networkClass: 'PUBLIC' },

  // AWS (AS16509)
  { cidr: '3.0.0.0/9', asn: 'AS16509', org: 'Amazon.com, Inc.', networkClass: 'PUBLIC' },
  { cidr: '13.32.0.0/15', asn: 'AS16509', org: 'Amazon.com, Inc.', networkClass: 'PUBLIC' },
  { cidr: '52.0.0.0/11', asn: 'AS16509', org: 'Amazon.com, Inc.', networkClass: 'PUBLIC' },
  { cidr: '54.144.0.0/12', asn: 'AS16509', org: 'Amazon.com, Inc.', networkClass: 'PUBLIC' },
  { cidr: '2600:1f00::/24', asn: 'AS16509', org: 'Amazon.com, Inc.', networkClass: 'PUBLIC' },

  // Fastly (AS54113)
  { cidr: '151.101.0.0/16', asn: 'AS54113', org: 'Fastly, Inc.', networkClass: 'PUBLIC' },
  { cidr: '199.232.0.0/16', asn: 'AS54113', org: 'Fastly, Inc.', networkClass: 'PUBLIC' },
  { cidr: '2a04:4e40::/32', asn: 'AS54113', org: 'Fastly, Inc.', networkClass: 'PUBLIC' },

  // Akamai (AS20940)
  { cidr: '23.32.0.0/11', asn: 'AS20940', org: 'Akamai Technologies, Inc.', networkClass: 'PUBLIC' },
  { cidr: '104.64.0.0/10', asn: 'AS20940', org: 'Akamai Technologies, Inc.', networkClass: 'PUBLIC' },
  { cidr: '2600:1400::/24', asn: 'AS20940', org: 'Akamai Technologies, Inc.', networkClass: 'PUBLIC' },

  // GitHub (AS36459)
  { cidr: '140.82.112.0/20', asn: 'AS36459', org: 'GitHub, Inc.', networkClass: 'PUBLIC' },
  { cidr: '192.30.252.0/22', asn: 'AS36459', org: 'GitHub, Inc.', networkClass: 'PUBLIC' },
  { cidr: '185.199.108.0/22', asn: 'AS36459', org: 'GitHub, Inc.', networkClass: 'PUBLIC' },

  // Microsoft (AS8075)
  { cidr: '13.64.0.0/11', asn: 'AS8075', org: 'Microsoft Corporation', networkClass: 'PUBLIC' },
  { cidr: '20.0.0.0/11', asn: 'AS8075', org: 'Microsoft Corporation', networkClass: 'PUBLIC' },
  { cidr: '40.64.0.0/10', asn: 'AS8075', org: 'Microsoft Corporation', networkClass: 'PUBLIC' },
  { cidr: '52.96.0.0/12', asn: 'AS8075', org: 'Microsoft Corporation', networkClass: 'PUBLIC' },
  { cidr: '2603:1000::/24', asn: 'AS8075', org: 'Microsoft Corporation', networkClass: 'PUBLIC' },

  // Quad9 (AS19281)
  { cidr: '9.9.9.0/24', asn: 'AS19281', org: 'Quad9', networkClass: 'PUBLIC' },
  { cidr: '149.112.112.0/24', asn: 'AS19281', org: 'Quad9', networkClass: 'PUBLIC' },
  { cidr: '2620:fe::/48', asn: 'AS19281', org: 'Quad9', networkClass: 'PUBLIC' },
];

export const BUILTIN_ASN_ENTRIES: readonly BuiltinAsnEntry[] = Object.freeze(
  RAW_BUILTIN_ENTRIES.map((entry) => Object.freeze({ ...entry })),
);

/** Builds a fresh AsnTrie populated with the immutable built-in offline table. */
export function createBuiltinAsnTrie(): AsnTrie {
  const trie = new AsnTrie();
  for (const entry of BUILTIN_ASN_ENTRIES) {
    trie.insert(entry.cidr, {
      asn: entry.asn,
      org: entry.org,
      networkClass: entry.networkClass,
    });
  }
  return trie;
}
