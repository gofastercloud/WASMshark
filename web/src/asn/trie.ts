import { parseCidr, parseIp, type IpVersion, type ParsedCidr, type ParsedIp } from './cidr.ts';

export type NetworkClass =
  | 'RFC1918'
  | 'CGNAT'
  | 'LINK_LOCAL'
  | 'LOOPBACK'
  | 'PUBLIC'
  | 'RESERVED';

export interface AsnLookupResult {
  readonly asn: string | null;
  readonly org: string;
  readonly networkClass: NetworkClass;
  readonly prefix: string;
}

export interface AsnRecordInput {
  readonly asn: string | null;
  readonly org: string;
  readonly networkClass: NetworkClass;
}

interface RadixNode {
  segLen: number;
  segBits: bigint;
  children: [RadixNode | null, RadixNode | null];
  entry: AsnLookupResult | null;
}

function createNode(segLen: number, segBits: bigint, entry: AsnLookupResult | null = null): RadixNode {
  return {
    segLen,
    segBits,
    children: [null, null],
    entry,
  };
}

function cloneNode(node: RadixNode): RadixNode {
  return {
    segLen: node.segLen,
    segBits: node.segBits,
    children: [
      node.children[0] ? cloneNode(node.children[0]) : null,
      node.children[1] ? cloneNode(node.children[1]) : null,
    ],
    entry: node.entry,
  };
}

function lowMask(bits: number): bigint {
  return bits <= 0 ? 0n : (1n << BigInt(bits)) - 1n;
}

/** Extracts `len` bits ending at bit offset `lowBit` (0 = LSB). */
function sliceBits(value: bigint, lowBit: number, len: number): bigint {
  if (len <= 0) {
    return 0n;
  }
  return (value >> BigInt(lowBit)) & lowMask(len);
}

/** Counts leading matching bits between two `len`-bit unsigned integers. */
function commonPrefixLen(a: bigint, b: bigint, len: number): number {
  let xor = a ^ b;
  if (xor === 0n) {
    return len;
  }
  let matched = 0;
  for (let i = len - 1; i >= 0; i--) {
    if (((xor >> BigInt(i)) & 1n) !== 0n) {
      break;
    }
    matched++;
  }
  return matched;
}

/**
 * Compact binary radix/prefix trie supporting longest-prefix-match lookup
 * for both IPv4 (/0-/32) and IPv6 (/0-/128) prefixes.
 */
export class AsnTrie {
  private readonly ipv4Root: RadixNode;
  private readonly ipv6Root: RadixNode;
  private prefixCount: number;

  constructor(
    ipv4Root: RadixNode = createNode(0, 0n),
    ipv6Root: RadixNode = createNode(0, 0n),
    prefixCount = 0,
  ) {
    this.ipv4Root = ipv4Root;
    this.ipv6Root = ipv6Root;
    this.prefixCount = prefixCount;
  }

  get size(): number {
    return this.prefixCount;
  }

  clone(): AsnTrie {
    return new AsnTrie(cloneNode(this.ipv4Root), cloneNode(this.ipv6Root), this.prefixCount);
  }

  insert(cidrInput: string | ParsedCidr, record: AsnRecordInput): boolean {
    const cidr = typeof cidrInput === 'string' ? parseCidr(cidrInput) : cidrInput;
    if (cidr === null) {
      return false;
    }

    const width = cidr.version === 4 ? 32 : 128;
    const entry: AsnLookupResult = {
      asn: record.asn,
      org: record.org,
      networkClass: record.networkClass,
      prefix: cidr.canonical,
    };

    let node = cidr.version === 4 ? this.ipv4Root : this.ipv6Root;
    let bitPos = width;
    let remaining = cidr.prefixLength;

    while (remaining > 0) {
      const nextBit = Number((cidr.network >> BigInt(bitPos - 1)) & 1n);
      const child = node.children[nextBit];

      if (child === null || child === undefined) {
        const segBits = sliceBits(cidr.network, bitPos - remaining, remaining);
        node.children[nextBit] = createNode(remaining, segBits, entry);
        this.prefixCount++;
        return true;
      }

      const cmpLen = remaining < child.segLen ? remaining : child.segLen;
      const incomingTop = sliceBits(cidr.network, bitPos - cmpLen, cmpLen);
      const childTop = child.segBits >> BigInt(child.segLen - cmpLen);
      const common = commonPrefixLen(incomingTop, childTop, cmpLen);

      if (common === child.segLen) {
        bitPos -= child.segLen;
        remaining -= child.segLen;
        node = child;
        continue;
      }

      // Split the existing child edge at `common` bits.
      const splitBits = child.segBits >> BigInt(child.segLen - common);
      const splitNode = createNode(common, splitBits, null);

      const childRemLen = child.segLen - common;
      child.segLen = childRemLen;
      child.segBits &= lowMask(childRemLen);
      const childBranchBit = Number((child.segBits >> BigInt(childRemLen - 1)) & 1n);
      splitNode.children[childBranchBit] = child;
      node.children[nextBit] = splitNode;

      if (common === remaining) {
        splitNode.entry = entry;
      } else {
        const newRemLen = remaining - common;
        const newBits = sliceBits(cidr.network, bitPos - remaining, newRemLen);
        const newBranchBit = 1 - childBranchBit;
        splitNode.children[newBranchBit] = createNode(newRemLen, newBits, entry);
      }

      this.prefixCount++;
      return true;
    }

    if (node.entry === null) {
      this.prefixCount++;
    }
    node.entry = entry;
    return true;
  }

  lookup(ipInput: string | ParsedIp): AsnLookupResult | null {
    const ip = typeof ipInput === 'string' ? parseIp(ipInput) : ipInput;
    if (ip === null) {
      return null;
    }

    const width = this.widthFor(ip.version);
    let node = ip.version === 4 ? this.ipv4Root : this.ipv6Root;
    let best: AsnLookupResult | null = node.entry;
    let bitPos = width;

    while (bitPos > 0) {
      const nextBit = Number((ip.value >> BigInt(bitPos - 1)) & 1n);
      const child = node.children[nextBit];
      if (child === null || child === undefined || bitPos < child.segLen) {
        break;
      }

      const ipSeg = sliceBits(ip.value, bitPos - child.segLen, child.segLen);
      if (ipSeg !== child.segBits) {
        break;
      }

      bitPos -= child.segLen;
      node = child;
      if (node.entry !== null) {
        best = node.entry;
      }
    }

    return best;
  }

  private widthFor(version: IpVersion): number {
    return version === 4 ? 32 : 128;
  }
}
