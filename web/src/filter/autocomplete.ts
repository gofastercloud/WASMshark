import {
  FILTER_FIELD_MAP,
  FILTER_FIELDS,
  type FilterFieldSchema,
  type FilterOperator,
} from './ast.ts';
import { tokenizeFilter, type FilterToken } from './parser.ts';

/** Category of an autocomplete suggestion chip. */
export type FilterSuggestionKind = 'field' | 'operator' | 'value' | 'logical';

/** Chip-ready autocomplete suggestion for the display-filter input. */
export interface FilterSuggestion {
  readonly label: string;
  readonly insertText: string;
  readonly kind: FilterSuggestionKind;
  readonly detail: string;
  readonly replaceStart: number;
  readonly replaceEnd: number;
}

const LOGICAL_SUGGESTIONS: readonly { label: string; detail: string }[] = [
  { label: '&&', detail: 'Logical AND' },
  { label: '||', detail: 'Logical OR' },
];

const OPERATOR_DETAILS: Record<FilterOperator, string> = {
  '==': 'Equals',
  '!=': 'Not equals',
  contains: 'Case-insensitive substring match',
};

function isOperatorToken(tok: FilterToken | undefined): boolean {
  if (tok === undefined) {
    return false;
  }
  return tok.kind === 'eq' || tok.kind === 'neq' || (tok.kind === 'word' && tok.text === 'contains');
}

function suggestFields(
  query: string,
  replaceStart: number,
  replaceEnd: number,
): FilterSuggestion[] {
  const lower = query.toLowerCase();
  const matches =
    lower.length === 0
      ? FILTER_FIELDS
      : FILTER_FIELDS.filter(
          (field) =>
            field.name.toLowerCase().startsWith(lower) ||
            field.name.toLowerCase().includes(lower),
        );

  return matches.map((field) => ({
    label: field.name,
    insertText: field.name,
    kind: 'field',
    detail: field.description,
    replaceStart,
    replaceEnd,
  }));
}

function suggestOperators(
  schema: FilterFieldSchema,
  query: string,
  replaceStart: number,
  replaceEnd: number,
  includeLogical: boolean,
): FilterSuggestion[] {
  const lower = query.toLowerCase();
  const out: FilterSuggestion[] = [];

  for (const op of schema.operators) {
    if (lower.length === 0 || op.startsWith(lower)) {
      out.push({
        label: op,
        insertText: op,
        kind: 'operator',
        detail: OPERATOR_DETAILS[op],
        replaceStart,
        replaceEnd,
      });
    }
  }

  if (includeLogical && lower.length === 0) {
    for (const logical of LOGICAL_SUGGESTIONS) {
      out.push({
        label: logical.label,
        insertText: logical.label,
        kind: 'logical',
        detail: logical.detail,
        replaceStart,
        replaceEnd,
      });
    }
  }

  return out;
}

function suggestValues(
  schema: FilterFieldSchema,
  query: string,
  replaceStart: number,
  replaceEnd: number,
): FilterSuggestion[] {
  const lower = query.toLowerCase();
  let candidates: readonly string[] = [];

  if (schema.enumValues !== undefined) {
    candidates = schema.enumValues;
  } else if (schema.type === 'boolean') {
    candidates = ['true', 'false'];
  }

  if (candidates.length === 0) {
    return [];
  }

  return candidates
    .filter((val) => lower.length === 0 || val.toLowerCase().startsWith(lower))
    .map((val) => ({
      label: val,
      insertText: val,
      kind: 'value',
      detail: `${schema.name} value`,
      replaceStart,
      replaceEnd,
    }));
}

function suggestLogical(replaceStart: number, replaceEnd: number): FilterSuggestion[] {
  return LOGICAL_SUGGESTIONS.map((item) => ({
    label: item.label,
    insertText: item.label,
    kind: 'logical',
    detail: item.detail,
    replaceStart,
    replaceEnd,
  }));
}

/**
 * Returns context-aware, chip-ready autocomplete suggestions for a display-filter
 * input string at the given cursor offset.
 */
//bsq:future-use gofastercloud/wasmshark#4
export function getFilterSuggestions(
  input: string,
  cursor: number = input.length,
): readonly FilterSuggestion[] {
  const pos = Math.max(0, Math.min(cursor, input.length));
  const prefix = input.slice(0, pos);
  const { tokens } = tokenizeFilter(prefix);

  if (tokens.length === 0) {
    return suggestFields('', pos, pos);
  }

  const last = tokens[tokens.length - 1]!;
  const prev = tokens[tokens.length - 2];
  const prev2 = tokens[tokens.length - 3];
  const hasTrailingSpace = last.end < pos;

  if (hasTrailingSpace) {
    if (
      last.kind === 'lparen' ||
      last.kind === 'and' ||
      last.kind === 'or' ||
      last.kind === 'not'
    ) {
      return suggestFields('', pos, pos);
    }

    if (isOperatorToken(last) && prev?.kind === 'word') {
      const schema = FILTER_FIELD_MAP.get(prev.text);
      if (schema !== undefined) {
        return suggestValues(schema, '', pos, pos);
      }
      return [];
    }

    if (last.kind === 'word' && !isOperatorToken(prev)) {
      const schema = FILTER_FIELD_MAP.get(last.text);
      if (schema !== undefined) {
        return suggestOperators(schema, '', pos, pos, schema.allowBare);
      }
      return [];
    }

    if (
      last.kind === 'rparen' ||
      ((last.kind === 'word' || last.kind === 'string') && isOperatorToken(prev))
    ) {
      return suggestLogical(pos, pos);
    }

    return [];
  }

  // Cursor is directly at the end of `last`.
  if (
    last.kind === 'lparen' ||
    last.kind === 'and' ||
    last.kind === 'or' ||
    last.kind === 'not'
  ) {
    return suggestFields('', pos, pos);
  }

  if (last.kind === 'eq' || last.kind === 'neq') {
    if (prev?.kind === 'word') {
      const schema = FILTER_FIELD_MAP.get(prev.text);
      if (schema !== undefined) {
        return suggestValues(schema, '', pos, pos);
      }
    }
    return [];
  }

  if (last.kind === 'word' || last.kind === 'string') {
    if (isOperatorToken(prev) && prev2?.kind === 'word') {
      const schema = FILTER_FIELD_MAP.get(prev2.text);
      if (schema !== undefined) {
        return suggestValues(schema, last.value, last.start, last.end);
      }
      return [];
    }

    if (prev?.kind === 'word' && !isOperatorToken(prev2)) {
      const schema = FILTER_FIELD_MAP.get(prev.text);
      if (schema !== undefined) {
        return suggestOperators(schema, last.text, last.start, last.end, false);
      }
    }

    if (
      prev === undefined ||
      prev.kind === 'lparen' ||
      prev.kind === 'and' ||
      prev.kind === 'or' ||
      prev.kind === 'not'
    ) {
      return suggestFields(last.text, last.start, last.end);
    }
  }

  return [];
}
