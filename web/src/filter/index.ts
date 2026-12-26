export {
  DNS_RCODE_VALUES,
  FILTER_FIELD_MAP,
  FILTER_FIELDS,
  PROTOCOL_VALUES,
  TLS_POSTURE_VALUES,
  type FilterDiagnostic,
  type FilterExpr,
  type FilterFieldName,
  type FilterFieldSchema,
  type FilterOperator,
  type FilterValue,
  type FilterValueType,
  type ParseFilterResult,
  type ProtocolValue,
  type TlsPostureValue,
} from './ast.ts';

export {
  MAX_FILTER_LENGTH,
  MAX_FILTER_TOKENS,
  MAX_PARSER_DEPTH,
  parseFilter,
  tokenizeFilter,
  type FilterToken,
  type TokenizeResult,
  type TokenKind,
} from './parser.ts';

export {
  compileFilter,
  type CompiledFilter,
  type CompileFilterOptions,
  type FilterableRecord,
} from './evaluator.ts';

export {
  getFilterSuggestions,
  type FilterSuggestion,
  type FilterSuggestionKind,
} from './autocomplete.ts';

/** Escapes backslashes and double quotes for inclusion in a double-quoted filter literal. */
export function escapeFilterString(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}
