// Hand-written Solidity subset parser (Phase 5, round 108):
// tokenizer + recursive-descent parser producing an AST with
// line/column positions. Stdlib-only, synchronous, deterministic,
// and it NEVER executes the code it parses.
//
// Why hand-written: the second language needs structure
// (contracts, state variables, functions, external calls,
// state writes in order) that a regex cannot see, and the
// skill installs and verifies offline, so an npm parser
// (@solidity-parser/parser was evaluated — MIT, the
// community-standard Solidity grammar — and NOT adopted
// this round: it would need a vendoring story that does
// not exist yet, and the prototype's first Solidity class
// does not need a full grammar) is out of scope.
// @solidity-parser/parser remains the documented upgrade
// path in docs/solidity-parser-v1.md if the detector set
// grows beyond what the subset grammar covers. That is a
// future decision (round 119's Acorn-vendoring decision
// covers the same question for JavaScript), not a blocker
// for this round.
//
// The grammar is a SUBSET (see docs/solidity-parser-v1.md
// for the full list): programs (pragma / import / using /
// contract / library / interface / free functions / struct /
// enum / event / error / user-defined value types),
// contracts with inheritance lists, state variables,
// functions (including constructor / receive / fallback),
// modifiers, and statements (blocks, variable declarations
// including tuple declarations, assignments, if / for /
// while / do-while, return / break / continue, emit,
// unchecked blocks, delete). Anything outside the subset
// fails with a SolParseError carrying line and column —
// the caller (the detector) counts that record in
// `skipped`, it NEVER falls back to scanning text with a
// regex.
//
// Safety properties:
// - Comments (including NatSpec /// and /** */) are stripped
//   by the tokenizer and string contents are single tokens,
//   so sink text inside a comment or a string never becomes
//   a call node.
// - Positions are 1-based line/column, taken from the first
//   token of each node.
// - Inline assembly is SKIPPED, not parsed (round 128):
//   an `assembly { ... }` statement becomes an
//   AssemblyStatement node whose Yul contents are never
//   analyzed — a state write via `sstore` inside assembly
//   is a documented miss (see
//   docs/solidity-parser-v1.md). Skipping keeps the rest
//   of the file analyzable: round 127's Merkl audit lost
//   ALL Solidity coverage of DistributionCreator.sol to a
//   single benign `mstore` block. try/catch IS in the
//   subset since round 131: the tried expression and the
//   try body are parsed, catch-clause bodies are skipped
//   (same treatment class as assembly); `abstract`
//   contracts and member-access types
//   (`DataTypes.ReserveData`) also parse since round 131.
//   Without those three, every Aave v3 file failed to
//   parse and the round-131 audit had zero Solidity
//   coverage.
'use strict';

class SolParseError extends Error {
  constructor(message, line, column) {
    super(`${message} (line ${line}, column ${column})`);
    this.name = 'SolParseError';
    this.line = line;
    this.column = column;
  }
}

// Reserved words that can never be a binding name. Type
// keywords (uint256, address, ...) are NOT in this set:
// they are ordinary name tokens the type parser consumes.
const RESERVED = new Set([
  'abstract', 'after', 'alias', 'apply', 'auto', 'case', 'catch',
  'contract', 'copyof', 'default', 'define', 'do', 'else', 'emit',
  'enum', 'error', 'event', 'external', 'false', 'final', 'for',
  'function', 'if', 'implements', 'import', 'in', 'inline',
  'interface', 'internal', 'is', 'let', 'library', 'macro',
  'mapping', 'match', 'memory', 'modifier', 'mutable', 'new',
  'null', 'of', 'override', 'payable', 'pragma', 'private',
  'public', 'pure', 'reference', 'relocatable', 'return',
  'returns', 'sealed', 'sizeof', 'static', 'storage', 'struct',
  'supports', 'switch', 'true', 'try', 'type', 'typedef',
  'typeof', 'unchecked', 'using', 'var', 'view', 'virtual',
  'while', 'assembly', 'break', 'continue', 'constructor',
  'delete', 'fallback', 'receive', 'revert', 'throw', 'calldata',
  'constant', 'immutable', 'transient', 'override',
]);

// `error` is a contextual keyword in Solidity (error definitions),
// so it remains usable as an ordinary identifier — Circle's
// SponsorPaymaster declares `(address recovered,
// ECDSA.RecoverError error,) = ECDSA.tryRecover(...)` (round 216).
function isDeclName(token) {
  return token.type === 'name'
    && (!RESERVED.has(token.value) || token.value === 'error');
}

// Storage-location / visibility / mutability keywords that
// may appear between a type and a variable name (or after a
// function parameter list). They are name tokens; the
// parsers that need them check by value.
const TYPE_QUALIFIERS = new Set([
  'memory', 'calldata', 'storage', 'public', 'private',
  'internal', 'external', 'constant', 'immutable', 'transient',
  'payable', 'pure', 'view', 'virtual',
]);

// Visibility qualifiers (a subset of TYPE_QUALIFIERS):
// recorded on FunctionDefinition nodes since round 109 —
// the access-control detectors only flag external/public
// functions (an internal/private function cannot be called
// by anyone directly; a function with no visibility
// qualifier is internal by the language default, so its
// visibility is null).
const VISIBILITY = new Set(['external', 'public', 'internal', 'private']);

// Number-literal units (`1 ether`, `30 days`). Consumed by
// the expression parser after a numeric literal.
const NUMBER_UNITS = new Set([
  'wei', 'gwei', 'ether', 'seconds', 'minutes', 'hours', 'days',
  'weeks', 'years',
]);

// The scale each unit multiplies its literal by (round 200):
// ether denominations are powers of 1000 (wei 1, gwei 1e9,
// ether 1e18); time units are seconds (1 minute = 60, 1 hour
// = 3600, 1 day = 86400, 1 week = 604800, 1 year = 365 days
// = 31536000, per the Solidity language definition). Before
// this round the parser recorded the unit name on the
// Literal node but nothing downstream applied the scale, so
// `DEFAULT_EB_PER_VALIDATOR / 1 ether` rendered — and read —
// as a division by 1 (the three SSV rounding false
// positives). scaledLiteralValue below is the one place the
// scale is applied; detectors that need a literal's VALUE
// must use it, never the raw token text.
const UNIT_SCALES = {
  wei: 1n,
  gwei: 10n ** 9n,
  ether: 10n ** 18n,
  seconds: 1n,
  minutes: 60n,
  hours: 3600n,
  days: 86400n,
  weeks: 604800n,
  years: 31536000n,
};

// The exact integer value of a numeric Literal node, unit
// scale applied, as a BigInt — or null when the literal has
// no exact integer value this parser can prove: a bare
// fraction (`1.5`), a fraction the unit does not make whole
// (`1.5 wei`), a negative exponent that does not divide
// evenly, or text outside the tokenizer's number grammar.
// Hex literals carry no unit in Solidity; a unit on one is
// not scaled (null — fail closed, never guess). `_`
// separators are stripped. The result is exact by
// construction: numerator and denominator are BigInts and
// the division must come out even.
function scaledLiteralValue(node) {
  if (!node || node.type !== 'Literal' || node.kind !== 'number') return null;
  if (typeof node.value !== 'string') return null;
  const text = node.value.replace(/_/g, '');
  const unit = node.unit || null;
  if (unit !== null && !Object.prototype.hasOwnProperty.call(UNIT_SCALES, unit)) return null;
  const scale = unit === null ? 1n : UNIT_SCALES[unit];
  if (/^0[xX][0-9a-fA-F]+$/.test(text)) {
    return unit === null ? BigInt(text) : null;
  }
  const match = /^(\d*)(?:\.(\d*))?(?:[eE]([+-]?\d+))?$/.exec(text);
  if (!match || (match[1] === '' && (match[2] === undefined || match[2] === ''))) return null;
  const intPart = match[1] || '';
  const fracPart = match[2] || '';
  let numerator = BigInt((intPart + fracPart) || '0') * scale;
  let denominator = 10n ** BigInt(fracPart.length);
  const exponent = match[3] === undefined ? 0 : Number(match[3]);
  if (!Number.isSafeInteger(exponent) || exponent > 1000 || exponent < -1000) return null;
  if (exponent >= 0) numerator *= 10n ** BigInt(exponent);
  else denominator *= 10n ** BigInt(-exponent);
  if (numerator % denominator !== 0n) return null;
  return numerator / denominator;
}

// Punctuation, longest first — the tokenizer tries them in
// this order at each position.
const PUNCTUATORS = [
  '...', '<<=', '>>=', '**=', '==', '!=', '<=', '>=', '&&',
  '||', '=>', '<<', '>>', '**', '+=', '-=', '*=', '/=', '%=',
  '&=', '|=', '^=', '++', '--', '&', '|', '^', '~', '!', '+',
  '-', '*', '/', '%', '<', '>', '=', '?', ':', ';', ',', '.',
  '(', ')', '[', ']', '{', '}',
];

function isIdentStart(ch) {
  return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch === '_' || ch === '$';
}

function isIdentPart(ch) {
  return isIdentStart(ch) || (ch >= '0' && ch <= '9');
}

function isDigit(ch) {
  return ch >= '0' && ch <= '9';
}

function isHexDigit(ch) {
  return isDigit(ch) || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
}

// Tokenize source into { type, value, line, column } tokens.
// type: 'name' | 'number' | 'string' | 'punct' | 'eof'.
// A string token's value is the decoded contents.
function tokenize(source) {
  const tokens = [];
  let i = 0;
  let line = 1;
  let column = 1;

  function advance(n = 1) {
    for (let k = 0; k < n; k += 1) {
      if (source[i] === '\n') { line += 1; column = 1; }
      else column += 1;
      i += 1;
    }
  }

  function position() {
    return { line, column };
  }

  while (i < source.length) {
    const ch = source[i];

    // Whitespace.
    if (ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '\f' || ch === '\v') {
      advance();
      continue;
    }

    // Comments (line, block, and NatSpec /// and /** */ —
    // all stripped; newlines inside still count).
    if (ch === '/' && source[i + 1] === '/') {
      while (i < source.length && source[i] !== '\n') advance();
      continue;
    }
    if (ch === '/' && source[i + 1] === '*') {
      const start = position();
      advance(2);
      let closed = false;
      while (i < source.length) {
        if (source[i] === '*' && source[i + 1] === '/') { advance(2); closed = true; break; }
        advance();
      }
      if (!closed) throw new SolParseError('unterminated block comment', start.line, start.column);
      continue;
    }

    const start = position();

    // Identifiers, including the `unicode` / `hex` string
    // prefixes (a prefix immediately followed by a quote
    // opens a string literal instead).
    if (isIdentStart(ch)) {
      let j = i;
      while (j < source.length && isIdentPart(source[j])) j += 1;
      const value = source.slice(i, j);
      if ((value === 'unicode' || value === 'hex')
        && (source[j] === '"' || source[j] === "'")) {
        const quote = source[j];
        let k = j + 1;
        let closed = false;
        while (k < source.length) {
          if (source[k] === '\\') { k += 2; continue; }
          if (source[k] === quote) { closed = true; k += 1; break; }
          if (source[k] === '\n') break;
          k += 1;
        }
        if (!closed) throw new SolParseError('unterminated string literal', start.line, start.column);
        const raw = source.slice(j, k);
        advance(k - i);
        tokens.push({ type: 'string', value: raw.slice(1, -1), raw, ...start });
        continue;
      }
      advance(j - i);
      tokens.push({ type: 'name', value, ...start });
      continue;
    }

    // Numbers: hex, decimal with `_` separators, fractions,
    // exponents (`1e18`). A following unit identifier is a
    // separate token for the expression parser to consume.
    if (isDigit(ch) || (ch === '.' && isDigit(source[i + 1] || ''))) {
      let j = i;
      if (source[j] === '0' && (source[j + 1] === 'x' || source[j + 1] === 'X')) {
        j += 2;
        while (j < source.length && (isHexDigit(source[j]) || source[j] === '_')) j += 1;
      } else {
        while (j < source.length && (isDigit(source[j]) || source[j] === '_')) j += 1;
        if (source[j] === '.') {
          j += 1;
          while (j < source.length && (isDigit(source[j]) || source[j] === '_')) j += 1;
        }
        if (source[j] === 'e' || source[j] === 'E') {
          let k = j + 1;
          if (source[k] === '+' || source[k] === '-') k += 1;
          if (isDigit(source[k] || '')) {
            j = k;
            while (j < source.length && (isDigit(source[j]) || source[j] === '_')) j += 1;
          }
        }
      }
      const value = source.slice(i, j);
      advance(j - i);
      tokens.push({ type: 'number', value, ...start });
      continue;
    }

    // Strings.
    if (ch === '"' || ch === "'") {
      const quote = ch;
      let j = i + 1;
      let closed = false;
      while (j < source.length) {
        if (source[j] === '\\') { j += 2; continue; }
        if (source[j] === quote) { closed = true; j += 1; break; }
        if (source[j] === '\n') break;
        j += 1;
      }
      if (!closed) throw new SolParseError('unterminated string literal', start.line, start.column);
      const raw = source.slice(i, j);
      advance(j - i);
      tokens.push({ type: 'string', value: raw.slice(1, -1), raw, ...start });
      continue;
    }

    // Punctuators (longest first).
    let matched = null;
    for (const p of PUNCTUATORS) {
      if (source.startsWith(p, i)) { matched = p; break; }
    }
    if (matched) {
      advance(matched.length);
      tokens.push({ type: 'punct', value: matched, ...start });
      continue;
    }

    throw new SolParseError(`unexpected character ${JSON.stringify(ch)}`, start.line, start.column);
  }

  tokens.push({ type: 'eof', value: '', line, column });
  return tokens;
}

const BINARY_PRECEDENCE = {
  '||': 1, '&&': 2,
  '|': 3, '^': 4, '&': 5,
  '==': 6, '!=': 6,
  '<': 7, '>': 7, '<=': 7, '>=': 7,
  '<<': 8, '>>': 8,
  '+': 9, '-': 9,
  '*': 10, '/': 10, '%': 10,
  '**': 11,
};

const ASSIGNMENT_OPERATORS = new Set([
  '=', '+=', '-=', '*=', '/=', '%=', '**=', '<<=', '>>=',
  '&=', '|=', '^=',
]);

class Parser {
  constructor(tokens) {
    this.tokens = tokens;
    this.pos = 0;
  }

  peek(offset = 0) {
    return this.tokens[Math.min(this.pos + offset, this.tokens.length - 1)];
  }

  next() {
    const token = this.tokens[this.pos];
    if (this.pos < this.tokens.length - 1) this.pos += 1;
    return token;
  }

  at(value) {
    const token = this.peek();
    return (token.type === 'name' || token.type === 'punct') && token.value === value;
  }

  atType(type) {
    return this.peek().type === type;
  }

  atEof() {
    return this.peek().type === 'eof';
  }

  match(value) {
    if (this.at(value)) { this.next(); return true; }
    return false;
  }

  expect(value, what) {
    if (!this.at(value)) {
      const token = this.peek();
      throw new SolParseError(
        `expected ${what || JSON.stringify(value)} but found ${JSON.stringify(token.value) || token.type}`,
        token.line, token.column,
      );
    }
    return this.next();
  }

  error(message, token) {
    const at = token || this.peek();
    throw new SolParseError(message, at.line, at.column);
  }

  // Skip a `;` when present.
  semicolon() {
    if (this.at(';')) this.next();
  }

  // Skip tokens to the next `;` at depth 0 (used for
  // pragma / import / using / event / error / type
  // declarations, which carry no analyzable code).
  skipToSemicolon() {
    let depth = 0;
    while (!this.atEof()) {
      const token = this.peek();
      if (token.value === '{' || token.value === '(' || token.value === '[') depth += 1;
      else if (token.value === '}' || token.value === ')' || token.value === ']') {
        if (depth === 0) break;
        depth -= 1;
      } else if (token.value === ';' && depth === 0) {
        this.next();
        return;
      }
      this.next();
    }
  }

  // Skip a balanced `{ ... }` block (used for struct /
  // enum bodies, which carry no analyzable code). The
  // opening `{` must be the current token.
  skipBracedBlock() {
    this.expect('{', "'{'");
    let depth = 1;
    while (!this.atEof() && depth > 0) {
      const token = this.next();
      if (token.value === '{') depth += 1;
      else if (token.value === '}') depth -= 1;
    }
    if (depth !== 0) this.error('unterminated block', this.peek());
  }

  // Collect the tokens inside a balanced `{ ... }` block
  // (round 190, F-01: inline assembly). The opening `{`
  // must be the current token. Returns the inner tokens
  // (without the outer braces) as [{ type, value }] in
  // source order, so later analysis can recognize the two
  // strict Yul shapes it can reason about — a pure copy
  // (`config_ := config`) and a keccak256 hash
  // (`id := keccak256(ptr, len)`) — instead of treating
  // every assembly block as opaque. Anything else stays
  // opaque; the tokens are inert data unless a consumer
  // matches a strict shape against them.
  collectBracedTokens() {
    this.expect('{', "'{'");
    const tokens = [];
    let depth = 1;
    while (!this.atEof() && depth > 0) {
      const token = this.next();
      if (token.value === '{') depth += 1;
      else if (token.value === '}') {
        depth -= 1;
        if (depth === 0) break;
      }
      if (depth > 0) tokens.push({ type: token.type, value: token.value });
    }
    if (depth !== 0) this.error('unterminated block', this.peek());
    return tokens;
  }

  // Parse a struct body `{ Type name; ... }` into member
  // descriptors [{ name, type }]. A struct member is
  // always a type plus a name plus `;` — no initializer,
  // no data location in a struct definition. (Round 190,
  // F-01: the hash-commitment rule needs the field list
  // to verify a keccak256 covers the whole struct.)
  parseStructMembers() {
    this.expect('{', "'{' after struct name");
    const members = [];
    while (!this.at('}') && !this.atEof()) {
      const type = this.parseType();
      const name = this.parseName('struct member name');
      this.expect(';', "';' after struct member");
      members.push({ name: name.name, type: type.text });
    }
    this.expect('}', "'}' after struct members");
    return members;
  }

  parseProgram() {
    const start = this.peek();
    const body = [];
    while (!this.atEof()) body.push(this.parseTopLevel());
    return { type: 'Program', body, line: start.line, column: start.column };
  }

  parseTopLevel() {
    const token = this.peek();
    if (token.type === 'name') {
      switch (token.value) {
        case 'pragma': {
          const start = this.next();
          this.skipToSemicolon();
          return { type: 'PragmaDirective', line: start.line, column: start.column };
        }
        case 'import': {
          const start = this.next();
          this.skipToSemicolon();
          return { type: 'ImportDirective', line: start.line, column: start.column };
        }
        case 'using': {
          const start = this.next();
          this.skipToSemicolon();
          return { type: 'UsingDirective', line: start.line, column: start.column };
        }
        case 'abstract': {
          // `abstract contract Pool is ...` — the
          // `abstract` keyword carries no analyzable
          // meaning for the detectors; consume it and
          // parse the contract that follows. (Round 131:
          // without this, Aave's Pool.sol failed to
          // parse at its declaration line.)
          this.next(); // 'abstract'
          return this.parseContract();
        }
        case 'contract':
        case 'library':
        case 'interface':
          return this.parseContract();
        case 'function':
          return this.parseFunction('function');
        case 'struct': {
          const start = this.next();
          const structName = this.parseName('struct name');
          const members = this.parseStructMembers();
          return { type: 'StructDefinition', name: structName.name, members, line: start.line, column: start.column };
        }
        case 'enum': {
          const start = this.next();
          this.parseName('enum name');
          this.skipBracedBlock();
          return { type: 'EnumDefinition', line: start.line, column: start.column };
        }
        case 'event': {
          const start = this.next();
          this.skipToSemicolon();
          return { type: 'EventDefinition', line: start.line, column: start.column };
        }
        case 'error': {
          const start = this.next();
          this.skipToSemicolon();
          return { type: 'ErrorDefinition', line: start.line, column: start.column };
        }
        case 'type': {
          const start = this.next();
          this.skipToSemicolon();
          return { type: 'UserDefinedValueTypeDefinition', line: start.line, column: start.column };
        }
        default:
          // A free file-level declaration — currently only
          // constants (`uint256 constant WAD = 1e18;`,
          // `PackedETH constant X = PackedETH.wrap(0);`)
          // parse here, via the state-variable parser:
          // type, qualifiers, name, optional initializer,
          // `;`. (Round 156, G-05b: Constants.sol,
          // ConstantsLib.sol, MathLib.sol, SSVCoreTypes.sol.)
          // Anything else still errors below.
          if (token.type === 'name' && !RESERVED.has(token.value)) {
            return this.parseStateVariable();
          }
          break;
      }
    }
    this.error(`unsupported top-level item ${JSON.stringify(token.value) || token.type}`, token);
    return null;
  }

  // A binding name: a `name` token that is NOT reserved.
  parseName(what) {
    const token = this.peek();
    if (token.type !== 'name' || RESERVED.has(token.value)) {
      this.error(`expected ${what || 'a name'}`, token);
    }
    this.next();
    return { type: 'Identifier', name: token.value, line: token.line, column: token.column };
  }

  parseContract() {
    const start = this.next(); // contract | library | interface
    const kind = start.value;
    const name = this.parseName('contract name');
    // ERC-7201 namespaced storage layout: `contract C
    // layout at erc7201("...") is ... {` — the `layout at
    // <expr>` annotation sits between the name and the `is`
    // bases (and may span lines, with the bases on the
    // following lines). The expression is a call
    // (`erc7201("...")`) or a numeric slot. (Round 156,
    // G-05a: IrmRouter.sol:18, GuardianSignals.sol:29.)
    let layoutAt = null;
    if (this.at('layout')) {
      this.next(); // 'layout'
      this.expect('at', "'at' after layout");
      layoutAt = this.parseExpression();
    }
    const bases = [];
    if (this.at('is')) {
      this.next();
      for (;;) {
        const base = this.parseName('base contract name');
        bases.push(base.name);
        // A base may carry constructor arguments:
        // `is ERC20("name", "symbol")` — skipped.
        if (this.at('(')) this.skipParens();
        if (!this.match(',')) break;
      }
    }
    this.expect('{', "'{' after contract header");
    const stateVars = [];
    const functions = [];
    // Modifier definitions are kept (round 110): the
    // tx.origin detector scans modifier bodies, where an
    // authorization check usually lives. Before this
    // round they were parsed and discarded — a contract
    // whose only tx.origin check sat in a modifier was
    // invisible to every detector.
    const modifiers = [];
    // Struct definitions are kept (round 190, F-01):
    // the hash-commitment rule reads a struct's field
    // list to verify a keccak256 covers the whole
    // struct. Like modifiers, they were parsed and
    // discarded before this round.
    const structs = [];
    while (!this.at('}') && !this.atEof()) {
      const part = this.parseContractPart(stateVars, functions);
      if (part && part.type === 'StateVariableDeclaration') stateVars.push(part);
      else if (part && part.type === 'FunctionDefinition') functions.push(part);
      else if (part && part.type === 'ModifierDefinition') modifiers.push(part);
      else if (part && part.type === 'StructDefinition') structs.push(part);
    }
    this.expect('}', "'}' after contract body");
    return {
      type: 'ContractDefinition', name: name.name, kind, bases,
      layoutAt, stateVars, functions, modifiers, structs, line: start.line, column: start.column,
    };
  }

  // Skip a parenthesized group (the current token must be
  // `(`); used for base-constructor arguments and modifier
  // arguments, whose contents carry no analyzable code
  // beyond nested calls — which are analyzed where they
  // appear in function bodies, not in headers.
  skipParens() {
    this.expect('(', "'('");
    let depth = 1;
    while (!this.atEof() && depth > 0) {
      const token = this.next();
      if (token.value === '(') depth += 1;
      else if (token.value === ')') depth -= 1;
    }
    if (depth !== 0) this.error('unterminated parenthesized group', this.peek());
  }

  parseContractPart(stateVars, functions) {
    const token = this.peek();
    if (token.type === 'name') {
      switch (token.value) {
        case 'function':
          // A function TYPE as a state variable starts with
          // `function (` — a definition has a name next.
          // (Round 180: same function-type support as the
          // parameter fix; a `function(...) internal name;`
          // state variable otherwise dies in parseFunction
          // with "expected function name".)
          if (this.peek(1).value === '(') break;
          return this.parseFunction('function');
        case 'constructor':
          return this.parseFunction('constructor');
        case 'receive':
          return this.parseFunction('receive');
        case 'fallback':
          return this.parseFunction('fallback');
        case 'modifier':
          return this.parseModifier();
        case 'struct': {
          const start = this.next();
          const structName = this.parseName('struct name');
          const members = this.parseStructMembers();
          return { type: 'StructDefinition', name: structName.name, members, line: start.line, column: start.column };
        }
        case 'enum': {
          const start = this.next();
          this.parseName('enum name');
          this.skipBracedBlock();
          return { type: 'EnumDefinition', line: start.line, column: start.column };
        }
        case 'event': {
          const start = this.next();
          this.skipToSemicolon();
          return { type: 'EventDefinition', line: start.line, column: start.column };
        }
        case 'error': {
          const start = this.next();
          this.skipToSemicolon();
          return { type: 'ErrorDefinition', line: start.line, column: start.column };
        }
        case 'type': {
          // A user-defined value type inside a contract
          // (`type PackedSSV is uint64;`) — mirrors the
          // top-level case. (Round 156, G-05d.)
          const start = this.next();
          this.skipToSemicolon();
          return { type: 'UserDefinedValueTypeDefinition', line: start.line, column: start.column };
        }
        case 'using': {
          const start = this.next();
          this.skipToSemicolon();
          return { type: 'UsingDirective', line: start.line, column: start.column };
        }
        default:
          break;
      }
    }
    // Otherwise: a state variable declaration.
    return this.parseStateVariable();
  }

  // A state variable: `Type [qualifiers...] name [= expr];`
  // Qualifiers (visibility, mutability, location) are
  // recorded on the node since round 200 — the rounding
  // detector's constant folder may only trust a declaration
  // whose qualifiers include `constant` (an `immutable` is
  // set in the constructor and a plain state variable can
  // change, so neither proves a value). Before this round
  // they were skipped: only the name mattered.
  parseStateVariable() {
    const start = this.peek();
    const type = this.parseType();
    // `override` is consumed here too, with an optional
    // base list (`address public override(Base) owner;`).
    // (Round 156, G-05c: OwnerManagerBase.sol:19,22 — the
    // third `override` position found in the r153 set, after
    // functions and modifiers.)
    const qualifiers = [];
    while (this.peek().type === 'name'
      && (TYPE_QUALIFIERS.has(this.peek().value) || this.peek().value === 'override')) {
      const qualifier = this.next();
      qualifiers.push(qualifier.value);
      if (qualifier.value === 'override' && this.at('(')) this.skipParens();
    }
    const name = this.parseName('state variable name');
    let initialValue = null;
    if (this.at('=')) {
      this.next();
      initialValue = this.parseExpression();
    }
    this.expect(';', "';' after state variable declaration");
    return {
      type: 'StateVariableDeclaration', name: name.name, typeText: type.text,
      qualifiers, initialValue, line: start.line, column: start.column,
    };
  }

  // Parse a type and return { text }. The text is only
  // descriptive — the analysis needs variable names, not
  // type structure. Supported: elementary and user-defined
  // names, `address payable`, `mapping(K => V)`, arrays
  // (`T[]`, `T[n]`), and `function` types (parsed loosely).
  parseType() {
    const start = this.peek();
    let text;
    if (this.at('mapping')) {
      this.next();
      this.expect('(', "'(' after mapping");
      const key = this.parseType();
      // Named mapping keys (Solidity >=0.8.18):
      // `mapping(address user => uint256)`. The key
      // name is a plain identifier and carries no
      // analyzable meaning. (Round 131: Aave's
      // PoolStorage `_positionManager` mapping failed
      // to parse without this.)
      if (this.peek().type === 'name' && !RESERVED.has(this.peek().value)) this.next();
      this.expect('=>', "'=>' in mapping");
      const value = this.parseType();
      // Named mapping VALUE (Solidity >=0.8.18):
      // `mapping(address account => bool value)`. The
      // value name is a plain identifier, like the key
      // name. (Round 134: Symbiotic's VaultV2
      // `mapping(address account => bool value)` failed
      // here — the key-name support from round 131 did
      // not cover the value name.)
      if (this.peek().type === 'name' && !RESERVED.has(this.peek().value)) this.next();
      this.expect(')', "')' after mapping");
      text = `mapping(${key.text} => ${value.text})`;
    } else if (this.at('function')) {
      this.next();
      this.parseParams();
      text = 'function';
      // Function-type qualifiers follow the parameter
      // list: visibility (`internal` / `external`) then
      // state mutability (`pure` / `view` / `payable`),
      // then optional `returns (...)`. (Round 180:
      // Agglayer's VaultBridgeToken.sol:402 passes a
      // `function(address, uint256) internal` callback
      // as a parameter — without this the whole file
      // failed to parse and all 13 detectors errored
      // on it, so the file was never swept.)
      // The loop is lenient about ordering: real code
      // follows the grammar order, but consuming any
      // qualifier or `returns` keyword here can only help.
      for (;;) {
        if (this.peek().type === 'name'
          && (this.peek().value === 'internal' || this.peek().value === 'external'
            || this.peek().value === 'pure' || this.peek().value === 'view'
            || this.peek().value === 'payable')) {
          this.next();
          continue;
        }
        if (this.at('returns')) {
          this.next();
          this.parseParams();
          continue;
        }
        break;
      }
    } else {
      // A reserved word can never be a type name: without
      // this guard `delete x;` would parse as a variable
      // declaration of type `delete` named `x`. Throwing
      // here makes tryParseVarDecl fall back to expression
      // parsing, where `delete` is handled as a unary
      // operator; in a genuine type position (state
      // variable, parameter) the error is real.
      if (this.peek().type === 'name' && RESERVED.has(this.peek().value)) {
        this.error(`expected a type but found keyword ${JSON.stringify(this.peek().value)}`, this.peek());
      }
      if (this.peek().type !== 'name') this.error('expected a type', this.peek());
      const base = this.next();
      text = base.value;
      if (text === 'address' && this.at('payable')) {
        this.next();
        text = 'address payable';
      }
      // Member-access types: `DataTypes.ReserveData`,
      // `IERC20.Metadata` — a dotted chain of names.
      // The analysis needs the name, not the
      // qualification path, so the chain is consumed as
      // one type text. (Round 131: without this, every
      // Aave file failed to parse at `mapping(address
      // => DataTypes.ReserveData)` and at parameters
      // typed `DataTypes.*`.)
      while (this.at('.')) {
        this.next();
        if (this.peek().type !== 'name') this.error('expected a type name after "."', this.peek());
        text += '.' + this.next().value;
      }
    }
    // Array suffixes: `T[]`, `T[3]`.
    while (this.at('[')) {
      this.next();
      if (!this.at(']')) this.parseExpression();
      this.expect(']', "']' after array length");
      text += '[]';
    }
    return { text, line: start.line, column: start.column };
  }

  // A modifier definition: `modifier name(params) { body }`
  // (the `_;` placeholder parses as an identifier
  // expression statement). The body is analyzed like any
  // function body for locals, but modifiers are never
  // analyzed for reentrancy themselves.
  parseModifier() {
    const start = this.next(); // 'modifier'
    const name = this.parseName('modifier name');
    const params = this.parseParams();
    // `override` (optionally with a base list, as on
    // functions) may follow the parameter list, before
    // `;` or the body. (Round 156, G-04a:
    // PositionManager.sol:156,162.) `virtual` may also
    // appear, in either order. (Round 217:
    // FiatTokenCeloV2_2.sol `modifier onlyFeeCaller()
    // virtual`.)
    let override = false;
    let virtual = false;
    for (;;) {
      if (this.at('override')) {
        this.next();
        override = true;
        if (this.at('(')) this.skipParens();
      } else if (this.at('virtual')) {
        this.next();
        virtual = true;
      } else break;
    }
    if (this.at(';')) {
      this.next();
      return {
        type: 'ModifierDefinition', name: name.name, params, body: null,
        override, virtual, line: start.line, column: start.column,
      };
    }
    const body = this.parseBlock();
    return {
      type: 'ModifierDefinition', name: name.name, params, body,
      override, virtual, line: start.line, column: start.column,
    };
  }

  // A function (or constructor / receive / fallback).
  // `kind` is 'function' | 'constructor' | 'receive' |
  // 'fallback'. Header tokens after the parameter list —
  // visibility, mutability, virtual / override, modifiers
  // (name, optionally with arguments), `returns (...)` —
  // are consumed in any order; modifier names are recorded
  // (the `nonReentrant` guard check reads them).
  parseFunction(kind) {
    const start = this.peek();
    if (kind === 'function') this.next(); // 'function'
    else this.next(); // 'constructor' | 'receive' | 'fallback'
    let name = null;
    if (kind === 'function') {
      name = this.parseName('function name');
    } else if (kind === 'constructor') {
      name = { type: 'Identifier', name: 'constructor', line: start.line, column: start.column };
    } else {
      name = { type: 'Identifier', name: kind, line: start.line, column: start.column };
    }
    const params = this.parseParams();
    const modifiers = [];
    let visibility = null;
    // State mutability (`view` / `pure` / `payable`),
    // recorded on the node (round 174): the
    // access-control detector's base-dispatcher bridge
    // never fires on a view/pure entry — a view/pure
    // function cannot call a state-changing override
    // through the unseen base call in compiling code.
    let mutability = null;
    // `virtual` / `override` are recorded on the node
    // (round 174): the access-control detector's
    // base-dispatcher bridge seeds from same-contract
    // internal functions declared `override` — a base
    // contract's dispatcher can reach them through
    // virtual dispatch. Before this round both keywords
    // were consumed and dropped.
    let virtual = false;
    let override = false;
    // Named return parameters (`returns (uint256 id)`), recorded
    // (round 188, F-01): a function that returns through a named
    // return has no `return` statement, so without the names the
    // value-flow analysis cannot tell which local is returned and
    // must report TAINTED. The names are the return-value identity
    // — `[{ name, type }]`, `name` null for unnamed returns, `[]`
    // when the function returns nothing. Additive only: no existing
    // consumer reads this field, and no node shape changes.
    let returnParams = [];
    // Header tokens until `{` (body) or `;` (no body).
    for (;;) {
      if (this.at('{') || this.at(';') || this.atEof()) break;
      if (this.at('returns')) {
        this.next();
        returnParams = this.parseParams();
        continue;
      }
      if (this.at('override')) {
        this.next();
        override = true;
        if (this.at('(')) this.skipParens();
        continue;
      }
      if (this.peek().type === 'name'
        && (TYPE_QUALIFIERS.has(this.peek().value) || this.peek().value === 'override')) {
        const qualifier = this.next();
        if (VISIBILITY.has(qualifier.value)) visibility = qualifier.value;
        if (qualifier.value === 'virtual') virtual = true;
        if (qualifier.value === 'override') override = true;
        if (qualifier.value === 'view' || qualifier.value === 'pure'
          || qualifier.value === 'payable') mutability = qualifier.value;
        continue;
      }
      if (this.peek().type === 'name' && !RESERVED.has(this.peek().value)) {
        const modifier = this.next();
        modifiers.push(modifier.value);
        if (this.at('(')) this.skipParens();
        continue;
      }
      this.error(`unexpected token ${JSON.stringify(this.peek().value)} in function header`, this.peek());
    }
    let body = null;
    if (this.at('{')) {
      body = this.parseBlock();
    } else {
      this.expect(';', "'{' or ';' after function header");
    }
    return {
      type: 'FunctionDefinition', name: name.name, kind, params, returnParams,
      modifiers, visibility, virtual, override, mutability, body, line: start.line, column: start.column,
    };
  }

  // A parameter list: `(` [param (`,` param)*] `)` where a
  // parameter is `Type [location] [name]`. Unnamed parameters
  // (interface functions) carry name null.
  parseParams() {
    this.expect('(', "'(' before parameters");
    const params = [];
    while (!this.at(')') && !this.atEof()) {
      const type = this.parseType();
      // Data location (`memory` / `calldata` /
      // `storage`) — recorded, not discarded (round
      // 190, F-01: the fresh-key rule must prove a
      // counter flows through a STORAGE reference,
      // not a memory copy). Value types carry no
      // location; the field stays null for them.
      let location = null;
      if (this.peek().type === 'name'
        && (this.peek().value === 'memory' || this.peek().value === 'calldata'
          || this.peek().value === 'storage')) {
        location = this.next().value;
      }
      let name = null;
      if (this.peek().type === 'name' && !RESERVED.has(this.peek().value)) {
        name = this.next().value;
      }
      params.push({ name, type: type.text, location });
      if (!this.match(',')) break;
    }
    this.expect(')', "')' after parameters");
    return params;
  }

  parseBlock() {
    const start = this.expect('{', "'{'");
    const body = [];
    while (!this.at('}') && !this.atEof()) body.push(this.parseStatement());
    this.expect('}', "'}'");
    return { type: 'BlockStatement', body, line: start.line, column: start.column };
  }

  parseStatement() {
    const token = this.peek();
    if (token.type === 'punct' && token.value === ';') {
      this.next();
      return { type: 'EmptyStatement', line: token.line, column: token.column };
    }
    if (token.type === 'punct' && token.value === '{') return this.parseBlock();
    if (token.type === 'name') {
      switch (token.value) {
        case 'unchecked': {
          if (this.peek(1).value === '{') {
            const start = this.next();
            const body = this.parseBlock();
            return { type: 'UncheckedBlock', body, line: start.line, column: start.column };
          }
          break;
        }
        case 'try': {
          // `try <external call> [returns (...)] { body }
          // catch [Error(...)] { } catch (...) { }` —
          // the tried expression and the try body are
          // parsed (and therefore analyzed); catch-clause
          // bodies are skipped, not analyzed (documented
          // miss, same treatment class as the assembly
          // skip in round 128). A catch clause may be
          // bare (`catch {}`), named (`catch
          // Error(string memory reason) {}`), or
          // parenthesized (`catch (bytes memory) {}`).
          // (Round 131: without this, Aave's Pool.sol
          // failed to parse at its two `try ... permit`
          // sites.)
          const start = this.next(); // 'try'
          const expression = this.parseExpression();
          if (this.at('returns')) {
            this.next();
            this.parseParams();
          }
          const body = this.parseBlock();
          while (this.at('catch')) {
            this.next(); // 'catch'
            if (this.peek().type === 'name' && !RESERVED.has(this.peek().value)) this.next();
            if (this.at('(')) this.skipParens();
            this.skipBracedBlock();
          }
          return { type: 'TryStatement', expression, body, line: start.line, column: start.column };
        }
        case 'if': {
          const start = this.next();
          this.expect('(', "'(' after if");
          const test = this.parseExpression();
          this.expect(')', "')' after if test");
          const consequent = this.parseStatement();
          let alternate = null;
          if (this.at('else')) { this.next(); alternate = this.parseStatement(); }
          return { type: 'IfStatement', test, consequent, alternate, line: start.line, column: start.column };
        }
        case 'for': {
          const start = this.next();
          this.expect('(', "'(' after for");
          let init = null;
          if (!this.at(';')) {
            // A for-init declaration does NOT consume its
            // `;` — the `;` is the separator between init
            // and test, consumed below.
            const decl = this.tryParseVarDecl(false);
            init = decl || this.parseExpression();
          }
          this.expect(';', "';' after for init");
          let test = null;
          if (!this.at(';')) test = this.parseExpression();
          this.expect(';', "';' after for test");
          let update = null;
          if (!this.at(')')) update = this.parseExpression();
          this.expect(')', "')' after for update");
          const body = this.parseStatement();
          return { type: 'ForStatement', init, test, update, body, line: start.line, column: start.column };
        }
        case 'while': {
          const start = this.next();
          this.expect('(', "'(' after while");
          const test = this.parseExpression();
          this.expect(')', "')' after while test");
          const body = this.parseStatement();
          return { type: 'WhileStatement', test, body, line: start.line, column: start.column };
        }
        case 'do': {
          const start = this.next();
          const body = this.parseStatement();
          this.expect('while', "'while' after do body");
          this.expect('(', "'(' after while");
          const test = this.parseExpression();
          this.expect(')', "')' after do-while test");
          this.semicolon();
          return { type: 'DoWhileStatement', test, body, line: start.line, column: start.column };
        }
        case 'return': {
          const start = this.next();
          let argument = null;
          if (!this.atEof() && !this.at(';') && !this.at('}')) argument = this.parseExpression();
          this.semicolon();
          return { type: 'ReturnStatement', argument, line: start.line, column: start.column };
        }
        case 'break': {
          const start = this.next();
          this.semicolon();
          return { type: 'BreakStatement', line: start.line, column: start.column };
        }
        case 'continue': {
          const start = this.next();
          this.semicolon();
          return { type: 'ContinueStatement', line: start.line, column: start.column };
        }
        case 'emit': {
          const start = this.next();
          const call = this.parseCallLike();
          this.semicolon();
          return { type: 'EmitStatement', call, line: start.line, column: start.column };
        }
        case 'revert': {
          // `revert;` is not valid Solidity, but the subset
          // parser is lenient: a bare `revert` parses with a
          // null argument. Real forms:
          //   `revert("reason");` (string reason),
          //   `revert();` (empty call),
          //   `revert NotOwner();` / `revert NotOwner(x);`
          //   (custom error call).
          // `revert` is a reserved word, so it cannot be an
          // expression primary — it needs its own statement
          // case (added round 109, so the if-revert guard
          // the access-control detectors recognize is
          // actually parseable).
          const start = this.next();
          let argument = null;
          if (!this.at(';')) {
            if (this.peek().type === 'string') {
              argument = this.parsePrimary();
            } else if (this.peek().type === 'punct' && this.peek().value === '(') {
              // `revert();` — an empty revert call,
              // represented as a call to `revert` with no
              // arguments (parseArguments expects the '(').
              const args = this.parseArguments();
              argument = {
                type: 'CallExpression',
                callee: { type: 'Identifier', name: 'revert', line: start.line, column: start.column },
                arguments: args,
                line: start.line, column: start.column,
              };
            } else if (this.peek().type === 'name' && !RESERVED.has(this.peek().value)) {
              argument = this.parseExpression();
            } else {
              this.error("expected a revert reason or custom error after 'revert'", this.peek());
            }
          }
          this.semicolon();
          return { type: 'RevertStatement', argument, line: start.line, column: start.column };
        }
        case 'assembly': {
          // Inline assembly (round 128): SKIP the block,
          // do not parse it. Its contents are Yul, a
          // different language the subset grammar does not
          // model, and a state write via `sstore` inside
          // assembly is a documented miss. The block is
          // skipped at token level with balanced braces —
          // strings are single tokens, so a `}` inside a
          // string cannot close the block early, and
          // nested Yul blocks (`function f() { ... }`)
          // nest correctly. The optional dialect string
          // (`assembly "evm"`) and flags (`("memory-safe")`)
          // are consumed first.
          //
          // Round 190 (F-01): the block's TOKENS are
          // kept on the node (`tokens`), so later
          // analysis can recognize the two strict Yul
          // shapes it can reason about — a pure copy
          // (`config_ := config`) and a keccak256 hash
          // (`id := keccak256(ptr, len)`) — instead of
          // treating every assembly block as opaque.
          // The tokens are inert data; every other
          // consumer still treats the statement as a
          // no-op, and an unrecognized shape stays
          // opaque (TAINTED), exactly as before.
          const start = this.next(); // 'assembly'
          if (this.peek().type === 'string') this.next();
          if (this.at('(')) this.skipParens();
          const tokens = this.collectBracedTokens();
          return { type: 'AssemblyStatement', tokens, line: start.line, column: start.column };
        }
        case 'try':
          this.error('try/catch is not supported by the subset parser', token);
          break;
        default:
          break;
      }
    }
    // Tuple declaration: `(Type name, Type name) = expr;`
    if (token.type === 'punct' && token.value === '(') {
      const tupleDecl = this.tryParseTupleDecl();
      if (tupleDecl) return tupleDecl;
    }
    // Variable declaration: `Type [qualifiers] name [= expr]
    // [, name [= expr]];` — attempted first, with position
    // restore, because a statement starting with a type name
    // is otherwise an expression statement.
    const decl = this.tryParseVarDecl();
    if (decl) return decl;
    const expr = this.parseExpression();
    this.semicolon();
    return { type: 'ExpressionStatement', expression: expr, line: expr.line, column: expr.column };
  }

  // Try to parse `(Type name, Type name) = expr;` at the
  // current position. Returns the node, or null (position
  // restored) when this is not a tuple declaration.
  tryParseTupleDecl() {
    const saved = this.pos;
    try {
      const start = this.next(); // '('
      const declarations = [];
      while (!this.at(')') && !this.atEof()) {
        // An empty element (`, ,` or a leading `,`): the
        // slot is skipped in the destructuring.
        if (this.at(',')) {
          declarations.push({ name: null, initialValue: null });
          this.next();
          continue;
        }
        this.parseType();
        while (this.peek().type === 'name' && TYPE_QUALIFIERS.has(this.peek().value)) this.next();
        if (!isDeclName(this.peek())) {
          this.pos = saved;
          return null;
        }
        const name = this.next();
        declarations.push({ name: name.value, initialValue: null });
        if (!this.match(',')) break;
      }
      this.expect(')', "')' after tuple declaration");
      if (!this.at('=')) {
        this.pos = saved;
        return null;
      }
      this.next();
      const initialValue = this.parseExpression();
      this.expect(';', "';' after tuple declaration");
      return {
        type: 'VariableDeclarationStatement', declarations, initialValue,
        line: start.line, column: start.column,
      };
    } catch (error) {
      if (!(error instanceof SolParseError)) throw error;
      this.pos = saved;
      return null;
    }
  }

  // Try to parse a variable declaration at the current
  // position. Returns the node, or null (position restored)
  // when this is not a declaration (an expression statement
  // starting with a type-like name, e.g. `uint(x);` or
  // `balances[x] = 0;`). When `consumeSemicolon` is false
  // (a for-init declaration) the trailing `;` is left for
  // the caller — it is the separator, not the statement's
  // terminator.
  tryParseVarDecl(consumeSemicolon = true) {
    const saved = this.pos;
    try {
      const start = this.peek();
      this.parseType();
      while (this.peek().type === 'name' && TYPE_QUALIFIERS.has(this.peek().value)) this.next();
      if (!isDeclName(this.peek())) {
        this.pos = saved;
        return null;
      }
      const declarations = [];
      for (;;) {
        const name = this.next();
        let initialValue = null;
        if (this.at('=')) {
          this.next();
          initialValue = this.parseExpression();
        }
        declarations.push({ name: name.value, initialValue });
        if (!this.match(',')) break;
        // A further declarator is a bare name (`uint a = 1,
        // b = 2;`) — no repeated type.
        if (!isDeclName(this.peek())) {
          this.pos = saved;
          return null;
        }
      }
      if (consumeSemicolon) this.expect(';', "';' after variable declaration");
      return {
        type: 'VariableDeclarationStatement', declarations,
        initialValue: null, line: start.line, column: start.column,
      };
    } catch (error) {
      if (!(error instanceof SolParseError)) throw error;
      this.pos = saved;
      return null;
    }
  }

  // Parse a call-like expression (`name(args)` or
  // `a.b.c(args)`, with optional `{...}` call options)
  // starting at the current position. Used for `emit`.
  parseCallLike() {
    const expr = this.parsePostfix();
    if (expr.type !== 'CallExpression') {
      this.error('expected a call expression', this.peek());
    }
    return expr;
  }

  parseExpression() {
    return this.parseAssignment();
  }

  parseAssignment() {
    const left = this.parseConditional();
    if (this.peek().type === 'punct' && ASSIGNMENT_OPERATORS.has(this.peek().value)) {
      const op = this.next();
      const right = this.parseAssignment();
      return {
        type: 'AssignmentExpression', operator: op.value, left, right,
        line: left.line, column: left.column,
      };
    }
    return left;
  }

  parseConditional() {
    const test = this.parseBinary(0);
    if (!this.at('?')) return test;
    this.next();
    const consequent = this.parseAssignment();
    this.expect(':', "':' in conditional");
    const alternate = this.parseAssignment();
    return {
      type: 'ConditionalExpression', test, consequent, alternate,
      line: test.line, column: test.column,
    };
  }

  parseBinary(minPrecedence) {
    let left = this.parseUnary();
    for (;;) {
      const token = this.peek();
      if (token.type !== 'punct') break;
      const op = token.value;
      if (!(op in BINARY_PRECEDENCE)) break;
      const precedence = BINARY_PRECEDENCE[op];
      if (precedence < minPrecedence) break;
      this.next();
      const right = this.parseBinary(op === '**' ? precedence : precedence + 1);
      left = { type: 'BinaryExpression', operator: op, left, right, line: left.line, column: left.column };
    }
    return left;
  }

  parseUnary() {
    const token = this.peek();
    if (token.type === 'punct' && (token.value === '!' || token.value === '~'
      || token.value === '+' || token.value === '-' || token.value === '++' || token.value === '--')) {
      const op = this.next();
      const argument = this.parseUnary();
      if (op.value === '++' || op.value === '--') {
        return { type: 'UpdateExpression', operator: op.value, argument, prefix: true, line: op.line, column: op.column };
      }
      return { type: 'UnaryExpression', operator: op.value, argument, line: op.line, column: op.column };
    }
    if (token.type === 'name' && token.value === 'delete') {
      const op = this.next();
      const argument = this.parseUnary();
      return { type: 'UnaryExpression', operator: 'delete', argument, line: op.line, column: op.column };
    }
    return this.parsePostfix();
  }

  parsePostfix() {
    let expr = this.parsePrimary();
    for (;;) {
      const token = this.peek();
      if (token.type === 'punct' && (token.value === '++' || token.value === '--')) {
        const op = this.next();
        expr = { type: 'UpdateExpression', operator: op.value, argument: expr, prefix: false, line: op.line, column: op.column };
        continue;
      }
      if (token.type === 'punct' && token.value === '.') {
        this.next();
        const prop = this.peek();
        if (prop.type !== 'name') this.error('expected a property name after .', prop);
        this.next();
        expr = {
          type: 'MemberExpression', object: expr,
          property: { type: 'Identifier', name: prop.value, line: prop.line, column: prop.column },
          computed: false, line: expr.line, column: expr.column,
        };
        continue;
      }
      if (token.type === 'punct' && token.value === '[') {
        this.next();
        // Solidity slices: `x[start:end]`, `x[start:]`,
        // `x[:end]`, `x[:]` — start/end are optional
        // expressions separated by `:`. (Round 192:
        // VRFCoordinatorV2_5 `extraArgs[4:]`.) A slice is
        // a copy, not an element access, so it gets its
        // own node type instead of MemberExpression.
        if (this.at(':')) {
          this.next();
          const end = this.at(']') ? null : this.parseExpression();
          this.expect(']', "']' after computed member");
          expr = {
            type: 'SliceExpression', object: expr, start: null, end,
            line: expr.line, column: expr.column,
          };
          continue;
        }
        const first = this.parseExpression();
        if (this.at(':')) {
          this.next();
          const end = this.at(']') ? null : this.parseExpression();
          this.expect(']', "']' after computed member");
          expr = {
            type: 'SliceExpression', object: expr, start: first, end,
            line: expr.line, column: expr.column,
          };
          continue;
        }
        this.expect(']', "']' after computed member");
        expr = {
          type: 'MemberExpression', object: expr, property: first,
          computed: true, line: expr.line, column: expr.column,
        };
        continue;
      }
      if (token.type === 'punct' && token.value === '{' && this.looksLikeCallOptions()) {
        // Call options: `callee{value: 1 ether}(args)`.
        // Solidity has no object literals, so `{` after a
        // callee in expression position is call options
        // ONLY when a `(` follows the closing brace —
        // otherwise it is the body of a `try` statement
        // (round 131), which the caller parses as a block.
        const options = this.parseCallOptions();
        this.expect('(', "'(' after call options");
        const args = this.parseArgumentsRest();
        expr = {
          type: 'CallExpression', callee: expr, arguments: args, options,
          line: expr.line, column: expr.column,
        };
        continue;
      }
      if (token.type === 'punct' && token.value === '(') {
        const args = this.parseArguments();
        expr = {
          type: 'CallExpression', callee: expr, arguments: args, options: null,
          line: expr.line, column: expr.column,
        };
        continue;
      }
      break;
    }
    return expr;
  }

  // Parse `{ key: value, ... }` call options (the current
  // token must be `{`). Keys are identifiers; values are
  // expressions.
  parseCallOptions() {
    this.expect('{', "'{' before call options");
    const options = [];
    while (!this.at('}') && !this.atEof()) {
      if (this.peek().type !== 'name') this.error('expected an option name in call options', this.peek());
      const key = this.next();
      this.expect(':', "':' in call options");
      const value = this.parseExpression();
      options.push({ key: key.value, value, line: key.line, column: key.column });
      if (!this.match(',')) break;
    }
    this.expect('}', "'}' after call options");
    return options;
  }

  // Lookahead: is the `{` at the current position a call-options
  // block, i.e. a balanced `{ ... }` followed by `(`? (Round 131:
  // `try callee(args) { body }` puts a block right after the
  // tried call; without this check the try body was swallowed
  // as call options and the parse failed.)
  looksLikeCallOptions() {
    let depth = 0;
    for (let i = this.pos; i < this.tokens.length; i += 1) {
      const token = this.tokens[i];
      if (token.value === '{') depth += 1;
      else if (token.value === '}') {
        depth -= 1;
        if (depth === 0) {
          const next = this.tokens[i + 1];
          return next !== undefined && next.value === '(';
        }
      }
    }
    return false;
  }

  parseArguments() {
    this.expect('(', "'(' before arguments");
    return this.parseArgumentsRest();
  }

  // Arguments after the opening `(` was consumed.
  parseArgumentsRest() {
    const args = [];
    while (!this.at(')') && !this.atEof()) {
      // A `{` argument is a struct-constructor literal
      // (`Foo({a: 1})`), parsed by parsePrimary as an
      // ObjectExpression — NOT call options (those only
      // follow a callee, and parsePostfix decides that
      // with the looksLikeCallOptions lookahead).
      args.push(this.parseAssignment());
      if (!this.match(',')) break;
    }
    this.expect(')', "')' after arguments");
    return args;
  }

  parsePrimary() {
    const token = this.peek();
    if (token.type === 'number') {
      this.next();
      let unit = null;
      if (this.peek().type === 'name' && NUMBER_UNITS.has(this.peek().value)) {
        unit = this.next().value;
      }
      return { type: 'Literal', value: token.value, kind: 'number', unit, line: token.line, column: token.column };
    }
    if (token.type === 'string') {
      this.next();
      // Adjacent string literals concatenate in Solidity
      // (`"a" "b"` is one literal). (Round 217:
      // BatchPayment.sol witness type string.)
      let value = token.value;
      while (this.peek().type === 'string') value += this.next().value;
      return { type: 'Literal', value, kind: 'string', line: token.line, column: token.column };
    }
    if (token.type === 'name') {
      if (token.value === 'true' || token.value === 'false') {
        this.next();
        return { type: 'Literal', value: token.value, kind: 'boolean', line: token.line, column: token.column };
      }
      if (token.value === 'new') {
        const start = this.next();
        const type = this.parseType();
        let options = null;
        if (this.at('{')) options = this.parseCallOptions();
        const args = this.parseArguments();
        return {
          type: 'NewExpression', callee: type.text, arguments: args, options,
          line: start.line, column: start.column,
        };
      }
      // `payable(...)` and `type(...)` are type conversions
      // / meta-type expressions, so they are usable as
      // primaries even though both words are keywords.
      // Every other reserved word is an error here.
      if (RESERVED.has(token.value) && token.value !== 'payable' && token.value !== 'type'
        && token.value !== 'error') {
        this.error(`unexpected keyword ${JSON.stringify(token.value)}`, token);
      }
      this.next();
      return { type: 'Identifier', name: token.value, line: token.line, column: token.column };
    }
    if (token.type === 'punct' && token.value === '(') {
      const start = this.next();
      // An empty tuple `()` — e.g. `abi.encodeCall(fn,
      // ())`. (Round 134: Symbiotic's UniversalDelegator
      // failed here.)
      if (this.at(')')) {
        this.next();
        return { type: 'TupleExpression', elements: [], line: start.line, column: start.column };
      }
      // A parenthesized expression, or a tuple when a
      // comma follows the first element. Tuple elements
      // may be elided (`, ,`) — an elision is a null
      // element. (Round 131: Aave's
      // `(vars.a, , , vars.d) = ...getFlags()` tuple
      // assignments failed here.)
      //
      // A tuple element may also be a declaration:
      // `(, bytes memory returnDataInternal) = ...`
      // declares the second element. After the element
      // expression (a bare type name), a data-location
      // qualifier plus a name — or a bare name — marks
      // a declarator; as an expression `uint256 a` is
      // invalid, so consuming it cannot misparse a real
      // expression tuple. (Round 134: Symbiotic's
      // UniversalDelegator failed here.)
      const element = () => {
        // A type-list element: a type name followed by
        // empty brackets (`Call[]`, `Call[][]`,
        // `uint256[]`) — the second argument of
        // `abi.decode(data, (Call[], Sweep[]))`. Empty
        // brackets are never a valid index expression, so
        // this cannot misparse a real expression; `[n]`
        // stays an index expression and is untouched.
        // (Round 156, G-04b: BasicCallResolver.sol:80-83.)
        // The name may carry a member-access chain
        // (`DataTypes.X[]`) — the lookahead walks `.name`
        // segments before the brackets. (Coordinator
        // integration fix, round 156: the builder's check
        // only covered a bare name.)
        // A declarator may follow the type (`uint256[]
        // memory x`), as with the bare-name declarator
        // below — as an expression `uint256[] x` is
        // invalid, so consuming it cannot misparse a real
        // expression tuple.
        let typeEnd = -1;
        if (this.peek().type === 'name' && !RESERVED.has(this.peek().value)) {
          let j = this.pos + 1;
          while (this.tokens[j] && this.tokens[j].value === '.'
            && this.tokens[j + 1] && this.tokens[j + 1].type === 'name') j += 2;
          if (this.tokens[j] && this.tokens[j].value === '['
            && this.tokens[j + 1] && this.tokens[j + 1].value === ']') typeEnd = j;
        }
        if (typeEnd !== -1) {
          const type = this.parseType();
          let isDeclarator = false;
          if (TYPE_QUALIFIERS.has(this.peek().value)) {
            const after = this.tokens[this.pos + 1];
            isDeclarator = !!after && after.type === 'name' && !RESERVED.has(after.value);
          } else if (this.peek().type === 'name' && !RESERVED.has(this.peek().value)) {
            isDeclarator = true;
          }
          if (isDeclarator) {
            if (TYPE_QUALIFIERS.has(this.peek().value)) this.next();
            const name = this.next();
            return {
              type: 'VariableDeclarator', name: name.value, typeText: type.text,
              line: type.line, column: type.column,
            };
          }
          return {
            type: 'TypeExpression', typeText: type.text,
            line: type.line, column: type.column,
          };
        }
        const expr = this.parseExpression();
        if (expr.type === 'Identifier') {
          // A bare name followed by a data-location
          // qualifier plus a name, or by a bare name, is
          // a declarator (`bytes memory x`, `uint256 a`)
          // — as an expression `uint256 a` is invalid,
          // so consuming it cannot misparse a real
          // expression tuple.
          let isDeclarator = false;
          if (TYPE_QUALIFIERS.has(this.peek().value)) {
            const after = this.tokens[this.pos + 1];
            isDeclarator = !!after && after.type === 'name' && !RESERVED.has(after.value);
          } else if (this.peek().type === 'name' && !RESERVED.has(this.peek().value)) {
            isDeclarator = true;
          }
          if (isDeclarator) {
            if (TYPE_QUALIFIERS.has(this.peek().value)) this.next();
            const name = this.next();
            return {
              type: 'VariableDeclarator', name: name.value, typeText: expr.name,
              line: expr.line, column: expr.column,
            };
          }
        }
        return expr;
      };
      const first = this.at(',') ? null : element();
      if (this.at(',')) {
        const elements = [first];
        while (this.match(',')) {
          if (this.at(')') || this.at(',')) { elements.push(null); continue; }
          elements.push(element());
        }
        this.expect(')', "')' after tuple");
        return { type: 'TupleExpression', elements, line: start.line, column: start.column };
      }
      if (first === null) this.error('empty parenthesized expression', start);
      this.expect(')', "')' after parenthesized expression");
      return first;
    }
    if (token.type === 'punct' && token.value === '{') {
      // A struct-constructor literal: `{ key: value,
      // ... }`, as in `DataTypes.X({ user: msg.sender,
      // ... })`. Only reachable in expression position
      // (a `{` in statement position is a block, handled
      // by parseStatement); call options are handled by
      // parsePostfix, which runs after the primary.
      // (Round 131: every Aave file failed at a struct
      // constructor argument before this.)
      const start = this.next();
      const properties = [];
      while (!this.at('}') && !this.atEof()) {
        if (this.peek().type !== 'name') this.error('expected a field name in struct literal', this.peek());
        const key = this.next();
        this.expect(':', "':' in struct literal");
        const value = this.parseExpression();
        properties.push({ key: key.value, value, line: key.line, column: key.column });
        if (!this.match(',')) break;
      }
      this.expect('}', "'}' after struct literal");
      return { type: 'ObjectExpression', properties, line: start.line, column: start.column };
    }
    if (token.type === 'punct' && token.value === '[') {
      // An array literal: `[a, b, c]`, as in
      // `return idx > 0 ? self._values[idx] :
      // [uint256(0), 0];`. Only reachable in primary
      // position (a `[` after a primary is an index
      // access, handled by parsePostfix). Elements are
      // full expressions; an empty literal `[]` is
      // allowed. (Round 134: Symbiotic's CheckpointsV2
      // failed here.)
      const start = this.next();
      const elements = [];
      while (!this.at(']') && !this.atEof()) {
        elements.push(this.parseExpression());
        if (!this.match(',')) break;
      }
      this.expect(']', "']' after array literal");
      return { type: 'ArrayExpression', elements, line: start.line, column: start.column };
    }
    this.error(`unexpected token ${JSON.stringify(token.value) || token.type} in expression`, token);
    return null;
  }
}

function parseSolidity(source) {
  if (typeof source !== 'string') {
    throw new SolParseError('source must be a string', 1, 1);
  }
  const parser = new Parser(tokenize(source));
  const program = parser.parseProgram();
  if (!parser.atEof()) {
    const token = parser.peek();
    throw new SolParseError(
      `unexpected trailing token ${JSON.stringify(token.value) || token.type}`,
      token.line, token.column,
    );
  }
  return program;
}

module.exports = parseSolidity;
module.exports.parseSolidity = parseSolidity;
module.exports.tokenize = tokenize;
module.exports.SolParseError = SolParseError;
module.exports.scaledLiteralValue = scaledLiteralValue;
module.exports.UNIT_SCALES = UNIT_SCALES;
