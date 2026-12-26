import { createBuiltinAsnTrie } from './builtinTable.ts';
import { importAsnTable, type ImportAsnOptions, type ImportAsnResult } from './csvImport.ts';
import { AsnTrie, type AsnLookupResult } from './trie.ts';

export {
  formatIp,
  matchCidr,
  parseCidr,
  parseIp,
  prefixMask,
  rangeToCidrs,
  type IpVersion,
  type ParsedCidr,
  type ParsedIp,
} from './cidr.ts';

export {
  AsnTrie,
  type AsnLookupResult,
  type AsnRecordInput,
  type NetworkClass,
} from './trie.ts';

export {
  BUILTIN_ASN_ENTRIES,
  createBuiltinAsnTrie,
  type BuiltinAsnEntry,
} from './builtinTable.ts';

export {
  importAsnTable,
  type ImportAsnOptions,
  type ImportAsnResult,
  type ImportDiagnostic,
} from './csvImport.ts';

/**
 * Unified offline ASN resolver facade backed by the built-in static prefix
 * table and optional in-memory CSV/TSV overlays.
 */
//bsq:future-use gofastercloud/wasmshark#4
export class AsnResolver {
  private trie: AsnTrie;

  constructor(initialTrie?: AsnTrie) {
    this.trie = initialTrie ? initialTrie.clone() : createBuiltinAsnTrie();
  }

  /** Number of prefixes currently loaded in the resolver's active trie. */
  get size(): number {
    return this.trie.size;
  }

  /** Looks up an IPv4 or IPv6 address using longest-prefix match. */
  lookup(ip: string): AsnLookupResult | null {
    return this.trie.lookup(ip);
  }

  /**
   * Parses local CSV/TSV text in memory and overlays it onto a cloned copy
   * of the current trie without mutating the built-in table.
   */
  importTable(
    text: string,
    options: Omit<ImportAsnOptions, 'baseTrie'> = {},
  ): ImportAsnResult {
    const result = importAsnTable(text, {
      ...options,
      baseTrie: this.trie,
    });
    this.trie = result.trie;
    return result;
  }

  /** Resets the resolver back to a fresh copy of the built-in offline table. */
  reset(): void {
    this.trie = createBuiltinAsnTrie();
  }
}
