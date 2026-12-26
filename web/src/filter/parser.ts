import { parseCidr, parseIp } from '../asn/index.ts';
import {
  FILTER_FIELD_MAP,
  type FilterDiagnostic,
  type FilterExpr,
  type FilterFieldSchema,
  type FilterOperator,
  type FilterValue,
  type ParseFilterResult,
} from './ast.ts';

export const MAX_FILTER_LENGTH = 8192;
export const MAX_FILTER_TOKENS = 1024;
export const MAX_PARSER_DEPTH = 64;

export type TokenKind =
  | 'word'
  | 'string'
  | 'eq'
  | 'neq'
  | 'and'
  | 'or'
  | 'not'
  | 'lparen'
  | 'rparen';

export interface FilterToken {
  readonly kind: TokenKind;
  readonly text: string;
  readonly value: string;
  readonly start: number;
  readonly end: number;
}

export interface TokenizeResult {
  readonly tokens: readonly FilterToken[];
  readonly diagnostics: readonly FilterDiagnostic[];
}

const WORD_CHAR_RE = /^[a-zA-Z0-9_.:/-]$/;
const PORT_RE = /^(0|[1-9]\d{0,4})$/;
const ASN_RE = /^(?:AS)?(\d{1,10})$/i;

/** Tokenizes a display-filter string while collecting lexical diagnostics. */
export function tokenizeFilter(input: string): TokenizeResult {
  const diagnostics: FilterDiagnostic[] = [];
  const tokens: FilterToken[] = [];

  const limit = input.length > MAX_FILTER_LENGTH ? MAX_FILTER_LENGTH : input.length;
  if (input.length > MAX_FILTER_LENGTH) {
    diagnostics.push({
      message: `Filter expression exceeds maximum length (${MAX_FILTER_LENGTH})`,
      start: MAX_FILTER_LENGTH,
      end: input.length,
    });
  }

  let i = 0;
  while (i < limit) {
    if (tokens.length >= MAX_FILTER_TOKENS) {
      diagnostics.push({
        message: `Filter expression exceeds maximum token count (${MAX_FILTER_TOKENS})`,
        start: i,
        end: limit,
      });
      break;
    }

    const ch = input[i]!;
    if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') {
      i++;
      continue;
    }

    if (ch === '(' || ch === ')') {
      const kind: TokenKind = ch === '(' ? 'lparen' : 'rparen';
      tokens.push({ kind, text: ch, value: ch, start: i, end: i + 1 });
      i++;
      continue;
    }

    if (ch === '!') {
      if (input[i + 1] === '=') {
        tokens.push({ kind: 'neq', text: '!=', value: '!=', start: i, end: i + 2 });
        i += 2;
      } else {
        tokens.push({ kind: 'not', text: '!', value: '!', start: i, end: i + 1 });
        i++;
      }
      continue;
    }

    if (ch === '=' || ch === '&' || ch === '|') {
      if (input[i + 1] === ch) {
        const text = ch + ch;
        const kind: TokenKind = ch === '=' ? 'eq' : ch === '&' ? 'and' : 'or';
        tokens.push({ kind, text, value: text, start: i, end: i + 2 });
        i += 2;
      } else {
        diagnostics.push({
          message: `Unexpected '${ch}'; did you mean '${ch}${ch}'?`,
          start: i,
          end: i + 1,
        });
        i++;
      }
      continue;
    }

    if (ch === '"' || ch === "'") {
      const quote = ch;
      const start = i;
      i++;
      let value = '';
      let closed = false;
      while (i < limit) {
        const cur = input[i]!;
        if (cur === '\\' && i + 1 < limit) {
          value += input[i + 1]!;
          i += 2;
          continue;
        }
        if (cur === quote) {
          closed = true;
          i++;
          break;
        }
        value += cur;
        i++;
      }
      if (!closed) {
        diagnostics.push({
          message: 'Unterminated string literal',
          start,
          end: i,
        });
      }
      tokens.push({
        kind: 'string',
        text: input.slice(start, i),
        value,
        start,
        end: i,
      });
      continue;
    }

    if (WORD_CHAR_RE.test(ch)) {
      const start = i;
      while (i < limit && WORD_CHAR_RE.test(input[i]!)) {
        i++;
      }
      const text = input.slice(start, i);
      tokens.push({ kind: 'word', text, value: text, start, end: i });
      continue;
    }

    diagnostics.push({
      message: `Unexpected character '${ch}'`,
      start: i,
      end: i + 1,
    });
    i++;
  }

  return { tokens, diagnostics };
}

class FilterParser {
  private readonly tokens: readonly FilterToken[];
  private readonly diagnostics: FilterDiagnostic[];
  private readonly inputLength: number;
  private pos = 0;
  private depth = 0;
  private depthExceeded = false;

  constructor(
    tokens: readonly FilterToken[],
    diagnostics: FilterDiagnostic[],
    inputLength: number,
  ) {
    this.tokens = tokens;
    this.diagnostics = diagnostics;
    this.inputLength = inputLength;
  }

  private peek(offset = 0): FilterToken | undefined {
    return this.tokens[this.pos + offset];
  }

  private advance(): FilterToken | undefined {
    const tok = this.tokens[this.pos];
    if (tok !== undefined) {
      this.pos++;
    }
    return tok;
  }

  private eofSpan(): { start: number; end: number } {
    const prev = this.tokens[this.pos - 1];
    if (prev) {
      return { start: prev.end, end: prev.end };
    }
    return { start: this.inputLength, end: this.inputLength };
  }

  private enterDepth(spanStart: number, spanEnd: number): boolean {
    if (this.depth >= MAX_PARSER_DEPTH) {
      if (!this.depthExceeded) {
        this.depthExceeded = true;
        this.diagnostics.push({
          message: `Filter expression exceeds maximum nesting depth (${MAX_PARSER_DEPTH})`,
          start: spanStart,
          end: spanEnd,
        });
      }
      return false;
    }
    this.depth++;
    return true;
  }

  private exitDepth(): void {
    if (this.depth > 0) {
      this.depth--;
    }
  }

  parse(): FilterExpr | null {
    if (this.tokens.length === 0) {
      return null;
    }

    const expr = this.parseOr();
    const trailing = this.peek();
    if (trailing !== undefined && !this.depthExceeded) {
      this.diagnostics.push({
        message: `Unexpected token '${trailing.text}'`,
        start: trailing.start,
        end: trailing.end,
      });
    }
    return expr;
  }

  private parseOr(): FilterExpr | null {
    let left = this.parseAnd();
    while (this.peek()?.kind === 'or') {
      const op = this.advance()!;
      const right = this.parseAnd();
      if (left === null || right === null) {
        if (right === null && !this.depthExceeded) {
          const span = this.peek() ?? this.eofSpan();
          this.diagnostics.push({
            message: "Expected expression after '||'",
            start: span.start,
            end: span.end,
          });
        }
        return null;
      }
      left = {
        kind: 'logical',
        operator: '||',
        left,
        right,
        start: left.start,
        end: right.end,
      };
      void op;
    }
    return left;
  }

  private parseAnd(): FilterExpr | null {
    let left = this.parseNot();
    while (this.peek()?.kind === 'and') {
      const op = this.advance()!;
      const right = this.parseNot();
      if (left === null || right === null) {
        if (right === null && !this.depthExceeded) {
          const span = this.peek() ?? this.eofSpan();
          this.diagnostics.push({
            message: "Expected expression after '&&'",
            start: span.start,
            end: span.end,
          });
        }
        return null;
      }
      left = {
        kind: 'logical',
        operator: '&&',
        left,
        right,
        start: left.start,
        end: right.end,
      };
      void op;
    }
    return left;
  }

  private parseNot(): FilterExpr | null {
    const tok = this.peek();
    if (tok?.kind === 'not') {
      this.advance();
      if (!this.enterDepth(tok.start, tok.end)) {
        return null;
      }
      try {
        const operand = this.parseNot();
        if (operand === null) {
          if (!this.depthExceeded) {
            const span = this.peek() ?? this.eofSpan();
            this.diagnostics.push({
              message: "Expected expression after '!'",
              start: span.start,
              end: span.end,
            });
          }
          return null;
        }
        return {
          kind: 'not',
          operand,
          start: tok.start,
          end: operand.end,
        };
      } finally {
        this.exitDepth();
      }
    }
    return this.parsePrimary();
  }

  private parsePrimary(): FilterExpr | null {
    const tok = this.peek();
    if (tok === undefined) {
      return null;
    }

    if (tok.kind === 'lparen') {
      this.advance();
      if (!this.enterDepth(tok.start, tok.end)) {
        return null;
      }
      try {
        const inner = this.parseOr();
        const close = this.peek();
        if (close?.kind === 'rparen') {
          this.advance();
          if (inner === null) {
            this.diagnostics.push({
              message: 'Empty parenthesized expression',
              start: tok.start,
              end: close.end,
            });
            return null;
          }
          return inner;
        }
        const span = close ?? this.eofSpan();
        this.diagnostics.push({
          message: "Expected ')'",
          start: span.start,
          end: span.end,
        });
        return inner;
      } finally {
        this.exitDepth();
      }
    }

    if (tok.kind === 'word') {
      return this.parseFieldPredicate();
    }

    this.diagnostics.push({
      message: `Unexpected token '${tok.text}'`,
      start: tok.start,
      end: tok.end,
    });
    this.advance();
    return null;
  }

  private parseOperatorToken(): { operator: FilterOperator; start: number; end: number } | null {
    const tok = this.peek();
    if (tok === undefined) {
      return null;
    }
    if (tok.kind === 'eq') {
      this.advance();
      return { operator: '==', start: tok.start, end: tok.end };
    }
    if (tok.kind === 'neq') {
      this.advance();
      return { operator: '!=', start: tok.start, end: tok.end };
    }
    if (tok.kind === 'word' && tok.text === 'contains') {
      this.advance();
      return { operator: 'contains', start: tok.start, end: tok.end };
    }
    return null;
  }

  private parseFieldPredicate(): FilterExpr | null {
    const fieldTok = this.advance()!;
    const schema = FILTER_FIELD_MAP.get(fieldTok.text);

    if (schema === undefined) {
      this.diagnostics.push({
        message: `Unknown filter field '${fieldTok.text}'`,
        start: fieldTok.start,
        end: fieldTok.end,
      });
      // Consume trailing operator/value if present so diagnostics stay localized.
      const op = this.parseOperatorToken();
      if (op !== null) {
        const next = this.peek();
        if (next?.kind === 'word' || next?.kind === 'string') {
          this.advance();
        }
      }
      return null;
    }

    const op = this.parseOperatorToken();
    if (op === null) {
      if (schema.allowBare) {
        return {
          kind: 'flag',
          field: schema.name,
          start: fieldTok.start,
          end: fieldTok.end,
        };
      }
      const span = this.peek() ?? { start: fieldTok.end, end: fieldTok.end };
      this.diagnostics.push({
        message: `Expected operator (${schema.operators.join(', ')}) after '${schema.name}'`,
        start: span.start,
        end: span.end,
      });
      return null;
    }

    if (!schema.operators.includes(op.operator)) {
      this.diagnostics.push({
        message: `Operator '${op.operator}' is not supported for field '${schema.name}'`,
        start: op.start,
        end: op.end,
      });
    }

    const valTok = this.peek();
    if (valTok === undefined || (valTok.kind !== 'word' && valTok.kind !== 'string')) {
      const span = valTok ?? this.eofSpan();
      this.diagnostics.push({
        message: `Expected value after '${op.operator}'`,
        start: span.start,
        end: span.end,
      });
      return null;
    }
    this.advance();

    const parsedValue = this.validateValue(schema, valTok);
    if (parsedValue === null) {
      return null;
    }

    return {
      kind: 'comparison',
      field: schema.name,
      operator: op.operator,
      value: parsedValue,
      start: fieldTok.start,
      end: valTok.end,
    };
  }

  private validateValue(schema: FilterFieldSchema, tok: FilterToken): FilterValue | null {
    const raw = tok.value;
    const fail = (message: string): null => {
      this.diagnostics.push({ message, start: tok.start, end: tok.end });
      return null;
    };
    const asString = (value = raw): FilterValue => ({
      kind: 'string',
      value,
      quoted: tok.kind === 'string',
      start: tok.start,
      end: tok.end,
    });

    switch (schema.type) {
      case 'boolean': {
        const lower = raw.toLowerCase();
        if (lower !== 'true' && lower !== 'false') {
          return fail(`Expected boolean 'true' or 'false' for '${schema.name}', got '${tok.text}'`);
        }
        return { kind: 'boolean', value: lower === 'true', raw: tok.text, start: tok.start, end: tok.end };
      }
      case 'number': {
        if (!PORT_RE.test(raw)) {
          return fail(`Invalid port number '${tok.text}' for '${schema.name}'`);
        }
        const n = Number(raw);
        if (!Number.isInteger(n) || n < 0 || n > 65535) {
          return fail(`Port '${tok.text}' out of range (0-65535)`);
        }
        return { kind: 'number', value: n, raw: tok.text, start: tok.start, end: tok.end };
      }
      case 'ip':
        return parseIp(raw) === null ? fail(`Invalid IP address '${tok.text}'`) : asString();
      case 'cidr':
        return parseCidr(raw) === null ? fail(`Invalid CIDR prefix '${tok.text}'`) : asString();
      case 'asn': {
        const match = ASN_RE.exec(raw);
        if (match === null) {
          return fail(`Invalid ASN '${tok.text}'; expected AS<number> or <number>`);
        }
        const asnNum = Number(match[1]);
        if (!Number.isInteger(asnNum) || asnNum < 0 || asnNum > 4294967295) {
          return fail(`ASN '${tok.text}' out of 32-bit range`);
        }
        return asString(`AS${asnNum}`);
      }
      case 'enum': {
        const lower = raw.toLowerCase();
        const allowed = schema.enumValues ?? [];
        if (!allowed.includes(lower)) {
          return fail(
            `Invalid value '${tok.text}' for '${schema.name}'; expected one of: ${allowed.join(', ')}`,
          );
        }
        return asString(lower);
      }
      case 'string':
        return asString();
    }
  }
}

/**
 * Parses a Wireshark-style display-filter string into a typed AST and
 * non-throwing syntax/semantic diagnostics.
 */
//bsq:future-use gofastercloud/wasmshark#4
export function parseFilter(input: string): ParseFilterResult {
  if (input.trim().length === 0) {
    return { ast: null, diagnostics: [] };
  }

  const { tokens, diagnostics: lexDiagnostics } = tokenizeFilter(input);
  const diagnostics = [...lexDiagnostics];
  const parser = new FilterParser(tokens, diagnostics, input.length);
  const ast = parser.parse();

  return {
    ast: diagnostics.length === 0 ? ast : null,
    diagnostics,
  };
}
