/** Diagnostic span produced by the display-filter lexer, parser, or validator. */
export interface FilterDiagnostic {
  readonly message: string;
  readonly start: number;
  readonly end: number;
}

/** Supported comparison operators in Wireshark-style display filters. */
export type FilterOperator = '==' | '!=' | 'contains';

/** Supported display-filter field names. */
export type FilterFieldName =
  | 'session'
  | 'ip'
  | 'ip.src'
  | 'ip.dst'
  | 'net'
  | 'asn'
  | 'asn.org'
  | 'proto'
  | 'port'
  | 'tcp.flags.rst'
  | 'tcp.retransmit'
  | 'tls.version'
  | 'tls.pqc'
  | 'tls.posture'
  | 'tls.sni'
  | 'tls.ja4'
  | 'dns.qname'
  | 'dns.rcode';

/** Semantic value type for a filter field. */
export type FilterValueType =
  | 'string'
  | 'number'
  | 'boolean'
  | 'ip'
  | 'cidr'
  | 'asn'
  | 'enum';

/** Supported protocol enum values for `proto`. */
export const PROTOCOL_VALUES = [
  'tcp',
  'udp',
  'dns',
  'http',
  'tls',
  'quic',
  'icmp',
  'arp',
] as const;

export type ProtocolValue = (typeof PROTOCOL_VALUES)[number];

/** Supported TLS PQC posture values for `tls.posture`. */
export const TLS_POSTURE_VALUES = [
  'pqc',
  'hybrid',
  'classical',
  'legacy',
  'unknown',
] as const;

export type TlsPostureValue = (typeof TLS_POSTURE_VALUES)[number];

/** Common DNS response code values for autocomplete suggestions. */
export const DNS_RCODE_VALUES = [
  'NOERROR',
  'FORMERR',
  'SERVFAIL',
  'NXDOMAIN',
  'REFUSED',
] as const;

/** Schema metadata describing a filterable field, its operators, and completions. */
export interface FilterFieldSchema {
  readonly name: FilterFieldName;
  readonly type: FilterValueType;
  readonly operators: readonly FilterOperator[];
  readonly allowBare: boolean;
  readonly enumValues?: readonly string[];
  readonly description: string;
  readonly placeholder: string;
}

/** Canonical registry of all supported display-filter fields. */
export const FILTER_FIELDS: readonly FilterFieldSchema[] = [
  {
    name: 'session',
    type: 'string',
    operators: ['==', '!=', 'contains'],
    allowBare: false,
    description: 'Session identifier',
    placeholder: '"sess-1"',
  },
  {
    name: 'ip',
    type: 'ip',
    operators: ['==', '!='],
    allowBare: false,
    description: 'Source or destination IPv4/IPv6 address',
    placeholder: '1.1.1.1',
  },
  {
    name: 'ip.src',
    type: 'ip',
    operators: ['==', '!='],
    allowBare: false,
    description: 'Source IPv4/IPv6 address',
    placeholder: '192.168.1.10',
  },
  {
    name: 'ip.dst',
    type: 'ip',
    operators: ['==', '!='],
    allowBare: false,
    description: 'Destination IPv4/IPv6 address',
    placeholder: '8.8.8.8',
  },
  {
    name: 'net',
    type: 'cidr',
    operators: ['==', '!='],
    allowBare: false,
    description: 'Source or destination IP within CIDR prefix',
    placeholder: '10.0.0.0/8',
  },
  {
    name: 'asn',
    type: 'asn',
    operators: ['==', '!='],
    allowBare: false,
    description: 'Autonomous System Number (e.g. AS13335)',
    placeholder: 'AS13335',
  },
  {
    name: 'asn.org',
    type: 'string',
    operators: ['==', '!=', 'contains'],
    allowBare: false,
    description: 'ASN organization name',
    placeholder: '"Cloudflare"',
  },
  {
    name: 'proto',
    type: 'enum',
    operators: ['==', '!='],
    allowBare: false,
    enumValues: PROTOCOL_VALUES,
    description: 'Network or application protocol',
    placeholder: 'tls',
  },
  {
    name: 'port',
    type: 'number',
    operators: ['==', '!='],
    allowBare: false,
    description: 'Source or destination TCP/UDP port',
    placeholder: '443',
  },
  {
    name: 'tcp.flags.rst',
    type: 'boolean',
    operators: ['==', '!='],
    allowBare: true,
    description: 'TCP RST flag set',
    placeholder: 'true',
  },
  {
    name: 'tcp.retransmit',
    type: 'boolean',
    operators: ['==', '!='],
    allowBare: true,
    description: 'TCP retransmission detected',
    placeholder: 'true',
  },
  {
    name: 'tls.version',
    type: 'string',
    operators: ['==', '!=', 'contains'],
    allowBare: false,
    description: 'Negotiated TLS protocol version',
    placeholder: '"TLSv1.3"',
  },
  {
    name: 'tls.pqc',
    type: 'boolean',
    operators: ['==', '!='],
    allowBare: true,
    description: 'Post-quantum cryptography key exchange negotiated',
    placeholder: 'true',
  },
  {
    name: 'tls.posture',
    type: 'enum',
    operators: ['==', '!='],
    allowBare: false,
    enumValues: TLS_POSTURE_VALUES,
    description: 'TLS post-quantum cryptography posture',
    placeholder: 'hybrid',
  },
  {
    name: 'tls.sni',
    type: 'string',
    operators: ['==', '!=', 'contains'],
    allowBare: false,
    description: 'TLS Server Name Indication hostname',
    placeholder: '"example.com"',
  },
  {
    name: 'tls.ja4',
    type: 'string',
    operators: ['==', '!=', 'contains'],
    allowBare: false,
    description: 'TLS JA4 client fingerprint',
    placeholder: '"t13d1516h2_..."',
  },
  {
    name: 'dns.qname',
    type: 'string',
    operators: ['==', '!=', 'contains'],
    allowBare: false,
    description: 'DNS query domain name',
    placeholder: '"example.com"',
  },
  {
    name: 'dns.rcode',
    type: 'string',
    operators: ['==', '!='],
    allowBare: false,
    enumValues: DNS_RCODE_VALUES,
    description: 'DNS response code',
    placeholder: 'NXDOMAIN',
  },
] as const;

/** Lookup map from field name to schema metadata. */
export const FILTER_FIELD_MAP: ReadonlyMap<string, FilterFieldSchema> = new Map(
  FILTER_FIELDS.map((field) => [field.name, field]),
);

/** Literal value node inside a comparison expression. */
export type FilterValue =
  | {
      readonly kind: 'string';
      readonly value: string;
      readonly quoted: boolean;
      readonly start: number;
      readonly end: number;
    }
  | {
      readonly kind: 'number';
      readonly value: number;
      readonly raw: string;
      readonly start: number;
      readonly end: number;
    }
  | {
      readonly kind: 'boolean';
      readonly value: boolean;
      readonly raw: string;
      readonly start: number;
      readonly end: number;
    };

/** Typed AST node for a parsed display-filter expression. */
export type FilterExpr =
  | {
      readonly kind: 'logical';
      readonly operator: '&&' | '||';
      readonly left: FilterExpr;
      readonly right: FilterExpr;
      readonly start: number;
      readonly end: number;
    }
  | {
      readonly kind: 'not';
      readonly operand: FilterExpr;
      readonly start: number;
      readonly end: number;
    }
  | {
      readonly kind: 'comparison';
      readonly field: FilterFieldName;
      readonly operator: FilterOperator;
      readonly value: FilterValue;
      readonly start: number;
      readonly end: number;
    }
  | {
      readonly kind: 'flag';
      readonly field: FilterFieldName;
      readonly start: number;
      readonly end: number;
    };

/** Result of parsing a display-filter string. */
export interface ParseFilterResult {
  readonly ast: FilterExpr | null;
  readonly diagnostics: readonly FilterDiagnostic[];
}
