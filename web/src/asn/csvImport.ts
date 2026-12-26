import { parseCidr, parseIp, rangeToCidrs } from './cidr.ts';
import { AsnTrie, type NetworkClass } from './trie.ts';

const DEFAULT_MAX_LINES = 200_000;
const DEFAULT_MAX_ENTRIES = 200_000;
const DEFAULT_MAX_INPUT_CHARS = 16 * 1024 * 1024;
const MAX_DIAGNOSTICS = 1000;

const VALID_NETWORK_CLASSES = new Set<NetworkClass>([
  'RFC1918',
  'CGNAT',
  'LINK_LOCAL',
  'LOOPBACK',
  'PUBLIC',
  'RESERVED',
]);

const ASN_RE = /^(?:AS)?(\d+)$/i;

export interface ImportAsnOptions {
  readonly baseTrie?: AsnTrie;
  readonly maxLines?: number;
  readonly maxEntries?: number;
  readonly maxInputChars?: number;
  readonly defaultNetworkClass?: NetworkClass;
}

export interface ImportDiagnostic {
  readonly line: number;
  readonly reason: string;
  readonly raw: string;
}

export interface ImportAsnResult {
  readonly trie: AsnTrie;
  readonly importedCount: number;
  readonly skippedCount: number;
  readonly truncated: boolean;
  readonly diagnostics: readonly ImportDiagnostic[];
}

function splitRow(line: string): string[] {
  if (line.includes('\t')) {
    return line.split('\t').map((cell) => cell.trim());
  }

  const fields: string[] = [];
  let current = '';
  let inQuotes = false;

  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i++;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === ',' && !inQuotes) {
      fields.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  fields.push(current.trim());
  return fields;
}

function normalizeAsn(raw: string): { valid: boolean; value: string | null } {
  const trimmed = raw.trim();
  if (
    trimmed.length === 0 ||
    trimmed === '-' ||
    trimmed.toLowerCase() === 'none' ||
    trimmed.toLowerCase() === 'null'
  ) {
    return { valid: true, value: null };
  }
  const match = ASN_RE.exec(trimmed);
  if (!match || !match[1]) {
    return { valid: false, value: null };
  }
  return { valid: true, value: `AS${match[1]}` };
}

function isHeaderRow(cols: readonly string[]): boolean {
  const first = (cols[0] ?? '').toLowerCase();
  if (parseCidr(first) !== null || parseIp(first) !== null) {
    return false;
  }
  const headerKeywords = new Set([
    'cidr',
    'prefix',
    'network',
    'subnet',
    'startip',
    'start_ip',
    'start',
    'ip_start',
    'endip',
    'end_ip',
    'asn',
    'as',
    'org',
    'organization',
    'as_name',
  ]);
  return cols.some((c) => headerKeywords.has(c.toLowerCase()));
}

function resolveNetworkClass(
  raw: string | undefined,
  fallback: NetworkClass,
): NetworkClass | null {
  if (raw === undefined || raw.trim().length === 0) {
    return fallback;
  }
  const upper = raw.trim().toUpperCase() as NetworkClass;
  return VALID_NETWORK_CLASSES.has(upper) ? upper : null;
}

/**
 * Parses local user-provided CSV/TSV ASN table text in memory and overlays
 * entries onto a fresh or cloned AsnTrie instance without mutating `baseTrie`.
 */
export function importAsnTable(
  text: string,
  options: ImportAsnOptions = {},
): ImportAsnResult {
  const trie = options.baseTrie ? options.baseTrie.clone() : new AsnTrie();
  const maxLines = options.maxLines ?? DEFAULT_MAX_LINES;
  const maxEntries = options.maxEntries ?? DEFAULT_MAX_ENTRIES;
  const maxInputChars = options.maxInputChars ?? DEFAULT_MAX_INPUT_CHARS;
  const defaultClass = options.defaultNetworkClass ?? 'PUBLIC';

  const diagnostics: ImportDiagnostic[] = [];
  let importedCount = 0;
  let skippedCount = 0;
  let truncated = false;

  const pushDiagnostic = (line: number, reason: string, raw: string): void => {
    skippedCount++;
    if (diagnostics.length < MAX_DIAGNOSTICS) {
      diagnostics.push({
        line,
        reason,
        raw: raw.length > 200 ? `${raw.slice(0, 200)}...` : raw,
      });
    }
  };

  if (typeof text !== 'string') {
    pushDiagnostic(0, 'Input must be a string', '');
    return { trie, importedCount, skippedCount, truncated, diagnostics };
  }

  if (text.length > maxInputChars) {
    pushDiagnostic(0, `Input exceeds max character limit (${maxInputChars})`, '');
    return { trie, importedCount, skippedCount, truncated: true, diagnostics };
  }

  const lines = text.split(/\r\n|\n|\r/);
  let sawFirstDataOrHeader = false;

  for (let idx = 0; idx < lines.length; idx++) {
    const lineNum = idx + 1;
    if (lineNum > maxLines) {
      truncated = true;
      break;
    }

    const rawLine = lines[idx] ?? '';
    const trimmed = rawLine.trim();
    if (trimmed.length === 0 || trimmed.startsWith('#') || trimmed.startsWith('//')) {
      continue;
    }

    const cols = splitRow(trimmed);
    if (!sawFirstDataOrHeader) {
      sawFirstDataOrHeader = true;
      if (isHeaderRow(cols)) {
        continue;
      }
    }

    if (cols.length < 3) {
      pushDiagnostic(lineNum, 'Expected at least 3 columns (cidr,asn,org)', rawLine);
      continue;
    }

    const firstCol = cols[0] ?? '';
    const parsedCidr = parseCidr(firstCol);

    if (parsedCidr !== null) {
      const asnNorm = normalizeAsn(cols[1] ?? '');
      if (!asnNorm.valid) {
        pushDiagnostic(lineNum, `Invalid ASN "${cols[1] ?? ''}"`, rawLine);
        continue;
      }
      const org = (cols[2] ?? '').trim();
      if (org.length === 0) {
        pushDiagnostic(lineNum, 'Organization name must not be empty', rawLine);
        continue;
      }
      const netClass = resolveNetworkClass(cols[3], defaultClass);
      if (netClass === null) {
        pushDiagnostic(lineNum, `Invalid networkClass "${cols[3] ?? ''}"`, rawLine);
        continue;
      }

      if (importedCount >= maxEntries) {
        truncated = true;
        break;
      }
      trie.insert(parsedCidr, {
        asn: asnNorm.value,
        org,
        networkClass: netClass,
      });
      importedCount++;
      continue;
    }

    // Try startIp,endIp,asn,org[,networkClass]
    if (cols.length < 4) {
      pushDiagnostic(lineNum, `Invalid CIDR "${firstCol}"`, rawLine);
      continue;
    }

    const startIp = parseIp(firstCol);
    const endIp = parseIp(cols[1] ?? '');
    if (startIp === null || endIp === null) {
      pushDiagnostic(lineNum, 'Invalid CIDR or IP range endpoints', rawLine);
      continue;
    }
    if (startIp.version !== endIp.version || startIp.value > endIp.value) {
      pushDiagnostic(lineNum, 'Invalid IP range order or mismatched IP versions', rawLine);
      continue;
    }

    const asnNorm = normalizeAsn(cols[2] ?? '');
    if (!asnNorm.valid) {
      pushDiagnostic(lineNum, `Invalid ASN "${cols[2] ?? ''}"`, rawLine);
      continue;
    }
    const org = (cols[3] ?? '').trim();
    if (org.length === 0) {
      pushDiagnostic(lineNum, 'Organization name must not be empty', rawLine);
      continue;
    }
    const netClass = resolveNetworkClass(cols[4], defaultClass);
    if (netClass === null) {
      pushDiagnostic(lineNum, `Invalid networkClass "${cols[4] ?? ''}"`, rawLine);
      continue;
    }

    const cidrs = rangeToCidrs(startIp, endIp);
    for (const cidr of cidrs) {
      if (importedCount >= maxEntries) {
        truncated = true;
        break;
      }
      trie.insert(cidr, {
        asn: asnNorm.value,
        org,
        networkClass: netClass,
      });
      importedCount++;
    }
    if (truncated) {
      break;
    }
  }

  return {
    trie,
    importedCount,
    skippedCount,
    truncated,
    diagnostics,
  };
}
