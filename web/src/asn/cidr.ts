export type IpVersion = 4 | 6;

export interface ParsedIp {
  readonly version: IpVersion;
  readonly value: bigint;
  readonly canonical: string;
}

export interface ParsedCidr {
  readonly version: IpVersion;
  readonly network: bigint;
  readonly prefixLength: number;
  readonly canonical: string;
}

const IPV4_MASK = 0xffffffffn;
const IPV6_MASK = (1n << 128n) - 1n;
const IPV4_OCTET_RE = /^(0|[1-9]\d{0,2})$/;
const IPV6_HEXTET_RE = /^[0-9a-fA-F]{1,4}$/;
const PREFIX_LEN_RE = /^(0|[1-9]\d{0,2})$/;

function bitWidth(version: IpVersion): number {
  return version === 4 ? 32 : 128;
}

/** Computes a bitmask with the top `prefixLength` bits set for IPv4 or IPv6. */
export function prefixMask(version: IpVersion, prefixLength: number): bigint {
  const width = bitWidth(version);
  const fullMask = version === 4 ? IPV4_MASK : IPV6_MASK;
  if (prefixLength <= 0) {
    return 0n;
  }
  if (prefixLength >= width) {
    return fullMask;
  }
  return (fullMask << BigInt(width - prefixLength)) & fullMask;
}

/** Formats an IPv4 32-bit or IPv6 128-bit bigint into its canonical string form. */
export function formatIp(version: IpVersion, value: bigint): string {
  if (version === 4) {
    const v = value & IPV4_MASK;
    return `${(v >> 24n) & 0xffn}.${(v >> 16n) & 0xffn}.${(v >> 8n) & 0xffn}.${v & 0xffn}`;
  }

  const v = value & IPV6_MASK;
  const hextets: number[] = new Array<number>(8);
  for (let i = 0; i < 8; i++) {
    const shift = BigInt((7 - i) * 16);
    hextets[i] = Number((v >> shift) & 0xffffn);
  }

  // RFC 5952: compress the longest run of consecutive zero hextets (length >= 2, leftmost on tie).
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;

  for (let i = 0; i < 8; i++) {
    if (hextets[i] === 0) {
      if (curStart === -1) {
        curStart = i;
        curLen = 1;
      } else {
        curLen++;
      }
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }

  if (bestLen < 2) {
    return hextets.map((h) => h.toString(16)).join(':');
  }

  const left = hextets.slice(0, bestStart).map((h) => h.toString(16)).join(':');
  const right = hextets.slice(bestStart + bestLen).map((h) => h.toString(16)).join(':');
  return `${left}::${right}`;
}

function parseIpv4Value(input: string): bigint | null {
  const parts = input.split('.');
  if (parts.length !== 4) {
    return null;
  }

  let acc = 0n;
  for (const part of parts) {
    if (!IPV4_OCTET_RE.test(part)) {
      return null;
    }
    const octet = Number(part);
    if (octet > 255) {
      return null;
    }
    acc = (acc << 8n) | BigInt(octet);
  }
  return acc;
}

function parseIpv6Hextets(side: string): number[] | null {
  if (side.length === 0) {
    return [];
  }
  const parts = side.split(':');
  const out: number[] = [];

  for (let i = 0; i < parts.length; i++) {
    const part = parts[i];
    if (part === undefined || part.length === 0) {
      return null;
    }
    if (part.includes('.')) {
      // Embedded IPv4 is only valid as the final 32 bits.
      if (i !== parts.length - 1) {
        return null;
      }
      const ipv4Val = parseIpv4Value(part);
      if (ipv4Val === null) {
        return null;
      }
      out.push(Number((ipv4Val >> 16n) & 0xffffn));
      out.push(Number(ipv4Val & 0xffffn));
    } else {
      if (!IPV6_HEXTET_RE.test(part)) {
        return null;
      }
      out.push(parseInt(part, 16));
    }
  }
  return out;
}

function parseIpv6Value(input: string): bigint | null {
  if (input.includes(':::')) {
    return null;
  }
  const doubleColonParts = input.split('::');
  if (doubleColonParts.length > 2) {
    return null;
  }

  let hextets: number[];
  if (doubleColonParts.length === 1) {
    const parsed = parseIpv6Hextets(doubleColonParts[0] ?? '');
    if (parsed === null || parsed.length !== 8) {
      return null;
    }
    hextets = parsed;
  } else {
    const leftSide = doubleColonParts[0] ?? '';
    const rightSide = doubleColonParts[1] ?? '';
    // Embedded IPv4 cannot appear before '::'.
    if (leftSide.includes('.')) {
      return null;
    }
    const left = parseIpv6Hextets(leftSide);
    const right = parseIpv6Hextets(rightSide);
    if (left === null || right === null) {
      return null;
    }
    const missing = 8 - (left.length + right.length);
    if (missing < 1) {
      return null;
    }
    hextets = [...left, ...new Array<number>(missing).fill(0), ...right];
  }

  let acc = 0n;
  for (const h of hextets) {
    acc = (acc << 16n) | BigInt(h);
  }
  return acc;
}

/** Parses an IPv4 or IPv6 address string, returning null on malformed input. */
export function parseIp(input: string): ParsedIp | null {
  if (typeof input !== 'string' || input.length === 0 || input.length > 45) {
    return null;
  }
  if (/\s/.test(input)) {
    return null;
  }

  if (input.includes(':')) {
    const value = parseIpv6Value(input);
    if (value === null) {
      return null;
    }
    return {
      version: 6,
      value,
      canonical: formatIp(6, value),
    };
  }

  const value = parseIpv4Value(input);
  if (value === null) {
    return null;
  }
  return {
    version: 4,
    value,
    canonical: formatIp(4, value),
  };
}

/** Parses an IPv4 or IPv6 CIDR string, zeroing host bits and returning null on malformed input. */
export function parseCidr(input: string): ParsedCidr | null {
  if (typeof input !== 'string' || input.length === 0 || input.length > 50) {
    return null;
  }
  if (/\s/.test(input)) {
    return null;
  }

  const slashIdx = input.indexOf('/');
  if (slashIdx <= 0 || slashIdx !== input.lastIndexOf('/')) {
    return null;
  }

  const ipPart = input.slice(0, slashIdx);
  const prefixPart = input.slice(slashIdx + 1);
  if (!PREFIX_LEN_RE.test(prefixPart)) {
    return null;
  }

  const ip = parseIp(ipPart);
  if (ip === null) {
    return null;
  }

  const prefixLength = Number(prefixPart);
  const maxPrefix = bitWidth(ip.version);
  if (prefixLength < 0 || prefixLength > maxPrefix) {
    return null;
  }

  const mask = prefixMask(ip.version, prefixLength);
  const network = ip.value & mask;
  return {
    version: ip.version,
    network,
    prefixLength,
    canonical: `${formatIp(ip.version, network)}/${prefixLength}`,
  };
}

/** Checks whether an IP address falls within a CIDR prefix. */
export function matchCidr(ipInput: string | ParsedIp, cidrInput: string | ParsedCidr): boolean {
  const ip = typeof ipInput === 'string' ? parseIp(ipInput) : ipInput;
  const cidr = typeof cidrInput === 'string' ? parseCidr(cidrInput) : cidrInput;
  if (ip === null || cidr === null || ip.version !== cidr.version) {
    return false;
  }
  const mask = prefixMask(cidr.version, cidr.prefixLength);
  return (ip.value & mask) === cidr.network;
}

function countTrailingZeroBits(value: bigint, maxBits: number): number {
  if (value === 0n) {
    return maxBits;
  }
  let count = 0;
  let v = value;
  while ((v & 1n) === 0n && count < maxBits) {
    v >>= 1n;
    count++;
  }
  return count;
}

function floorLog2(value: bigint): number {
  let bits = 0;
  let v = value;
  while (v > 1n) {
    v >>= 1n;
    bits++;
  }
  return bits;
}

/** Decomposes an inclusive [startIp, endIp] range into minimal covering CIDR blocks. */
export function rangeToCidrs(startIp: ParsedIp, endIp: ParsedIp): ParsedCidr[] {
  if (startIp.version !== endIp.version || startIp.value > endIp.value) {
    return [];
  }

  const width = bitWidth(startIp.version);
  const result: ParsedCidr[] = [];
  let cur = startIp.value;
  const end = endIp.value;

  while (cur <= end) {
    const alignBits = countTrailingZeroBits(cur, width);
    const remaining = end - cur + 1n;
    const sizeBits = floorLog2(remaining);
    const blockBits = alignBits < sizeBits ? alignBits : sizeBits;
    const prefixLength = width - blockBits;

    result.push({
      version: startIp.version,
      network: cur,
      prefixLength,
      canonical: `${formatIp(startIp.version, cur)}/${prefixLength}`,
    });

    cur += 1n << BigInt(blockBits);
  }

  return result;
}
