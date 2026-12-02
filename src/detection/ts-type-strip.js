// TypeScript type-stripping (round 167, G-16): a single-pass scanner
// that blanks TypeScript-only syntax out of a source string so the
// Acorn-backed JS parser can read `.ts` files. Blanking replaces
// stripped characters with spaces (newlines kept), so the output has
// the EXACT same length and the same newline count as the input —
// finding lines still pin to source lines.
//
// The stripper is a fallback only: `parseJavaScript` tries the raw
// source first (module, then script) and only strips when both fail.
// A file that already parses as plain JS is never touched by this
// module, so a stripping mistake can only affect a file that would
// otherwise be skipped entirely.
//
// What it blanks: `import type` / `export type` statements;
// `interface` / `type` / `enum` / `namespace` declarations;
// `declare` (whole declaration for module/namespace/global/
// function/class, the keyword alone otherwise); access modifiers
// (`private` / `public` / `protected` / `readonly`, plus `abstract`
// / `override`); type annotations on parameters, variables and
// class fields; return types; `as` / `satisfies` casts; non-null
// postfix `!`; `implements` clauses; generics in value position
// (`foo<T>(...)`, `new Set<T>()`) and in `extends` heritage.
//
// What it never touches: `?.` optional chaining, `:` in object
// literals and ternaries, `<` comparisons, and anything inside a
// string, comment, template-literal text, or regex literal.
'use strict';

// Keywords that start an expression, so a `/` after them opens a
// regex literal rather than dividing (e.g. `return /re/.test(x)`).
// Any other identifier ends an expression, so `/` after it divides.
const REGEX_AFTER_KEYWORDS = new Set([
  'return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete',
  'void', 'await', 'yield', 'case', 'do', 'else', 'throw',
]);

// Words blanked as standalone modifiers (pass B). `abstract` and
// `override` are not in the G-16 list but are the same shape: a
// bare modifier word before a member, never valid JS there.
const MODIFIER_WORDS = new Set([
  'private', 'public', 'protected', 'readonly', 'abstract', 'override',
]);

// Punctuation that can open a paren/bracket/brace group.
const OPENERS = { '(': ')', '[': ']', '{': '}' };
const CLOSERS = { ')': '(', ']': '[', '}': '{' };

// ---------------------------------------------------------------- tokenizer

// One token: { type, value, start, end } where type is 'ident',
// 'number', 'string', 'template', 'regex', or 'punct'. Comments and
// whitespace are skipped (they never blank and never count as a
// "previous significant token"). Template literals emit one
// 'template' token per text chunk plus the real code tokens inside
// `${ ... }`; the `${` brace and its closing `}` are ordinary
// '{' / '}' tokens so brace matching stays correct.
function tokenize(source) {
  const tokens = [];
  const n = source.length;
  let i = 0;

  // Template frames: { braceDepth } — braceDepth counts the `${`
  // brace itself (1) plus code braces opened inside it.
  const templateStack = [];

  function prevSignificant() {
    return tokens.length ? tokens[tokens.length - 1] : null;
  }

  // `/` opens a regex unless the previous significant token ends an
  // expression: identifier (other than an expression-start keyword),
  // number, string, template, regex, `)`, `]`, `}`.
  function slashIsRegex() {
    const prev = prevSignificant();
    if (!prev) return true;
    if (prev.type === 'ident') return REGEX_AFTER_KEYWORDS.has(prev.value);
    if (prev.type === 'number' || prev.type === 'string'
      || prev.type === 'template' || prev.type === 'regex') return false;
    if (prev.type === 'punct' && (prev.value === ')' || prev.value === ']'
      || prev.value === '}')) return false;
    return true;
  }

  function push(type, value, start, end) {
    tokens.push({ type, value, start, end });
  }

  // Scan one regex literal starting at the `/` at index `start`.
  // Returns the index just past the flags, or `start + 1` if the
  // literal is unterminated (error-tolerant: the parse will fail
  // anyway, but the scanner must not loop forever).
  function scanRegex(start) {
    let j = start + 1;
    let inClass = false;
    while (j < n) {
      const c = source[j];
      if (c === '\\') { j += 2; continue; }
      if (c === '\n' || c === '\r') break;
      if (c === '[') inClass = true;
      else if (c === ']') inClass = false;
      else if (c === '/' && !inClass) {
        j += 1;
        while (j < n && /[A-Za-z]/.test(source[j])) j += 1;
        return j;
      }
      j += 1;
    }
    return start + 1;
  }

  // Scan template text starting just after a backtick or a `}` that
  // closed an interpolation. Emits one 'template' token for the
  // chunk and, on `${`, the '{' token and a new frame. Returns the
  // index to continue from, or -1 when the literal ends.
  function scanTemplateText(start) {
    let j = start;
    while (j < n) {
      const c = source[j];
      if (c === '\\') { j += 2; continue; }
      if (c === '`') {
        push('template', source.slice(start, j + 1), start, j + 1);
        return j + 1;
      }
      if (c === '$' && source[j + 1] === '{') {
        push('template', source.slice(start, j), start, j);
        push('punct', '{', j + 1, j + 2);
        templateStack.push({ braceDepth: 1 });
        return j + 2;
      }
      j += 1;
    }
    push('template', source.slice(start, j), start, j);
    return -1;
  }

  // Hashbang line (node scripts): skip it like a comment.
  if (source.startsWith('#!')) {
    while (i < n && source[i] !== '\n') i += 1;
  }

  while (i < n) {
    // Inside a template literal we are either in text (handled by
    // scanTemplateText, which returns here only at a chunk boundary)
    // or in code inside `${ ... }` (handled below as normal code).
    // scanTemplateText is entered from the backtick branch; after it
    // returns an index we continue the loop in code mode.
    const c = source[i];

    // Whitespace.
    if (c === ' ' || c === '\t' || c === '\n' || c === '\r'
      || c === '\v' || c === '\f') { i += 1; continue; }

    // Comments (never tokens, never blanked, never "previous").
    if (c === '/' && source[i + 1] === '/') {
      while (i < n && source[i] !== '\n') i += 1;
      continue;
    }
    if (c === '/' && source[i + 1] === '*') {
      const end = source.indexOf('*/', i + 2);
      i = end === -1 ? n : end + 2;
      continue;
    }

    // Strings.
    if (c === "'" || c === '"') {
      const quote = c;
      let j = i + 1;
      while (j < n) {
        if (source[j] === '\\') { j += 2; continue; }
        if (source[j] === quote) { j += 1; break; }
        if (source[j] === '\n') break;
        j += 1;
      }
      push('string', source.slice(i, j), i, j);
      i = j;
      continue;
    }

    // Template literal (opener or a nested one inside `${ ... }`).
    if (c === '`') {
      const next = scanTemplateText(i + 1);
      if (next === -1) { i = n; break; }
      i = next;
      continue;
    }

    // Template interpolation close: a `}` at braceDepth 1 closes
    // the interpolation instead of a code brace.
    if (c === '}' && templateStack.length > 0
      && templateStack[templateStack.length - 1].braceDepth === 1) {
      push('punct', '}', i, i + 1);
      templateStack.pop();
      i += 1;
      const next = scanTemplateText(i);
      if (next === -1) { i = n; break; }
      i = next;
      continue;
    }

    // Numbers (0x/0b/0o, decimals, exponents, separators, bigint n).
    if (/[0-9]/.test(c) || (c === '.' && /[0-9]/.test(source[i + 1] || ''))) {
      let j = i;
      if (c === '0' && /[xXbBoO]/.test(source[j + 1] || '')) {
        j += 2;
        while (j < n && /[0-9A-Fa-f_]/.test(source[j])) j += 1;
      } else {
        while (j < n && /[0-9_]/.test(source[j])) j += 1;
        if (source[j] === '.' && /[0-9]/.test(source[j + 1] || '')) {
          j += 1;
          while (j < n && /[0-9_]/.test(source[j])) j += 1;
        }
        if (/[eE]/.test(source[j] || '')) {
          let k = j + 1;
          if (source[k] === '+' || source[k] === '-') k += 1;
          if (/[0-9]/.test(source[k] || '')) {
            j = k;
            while (j < n && /[0-9_]/.test(source[j])) j += 1;
          }
        }
      }
      if (source[j] === 'n') j += 1;
      push('number', source.slice(i, j), i, j);
      i = j;
      continue;
    }

    // Identifiers / keywords.
    if (/[A-Za-z_$]/.test(c)) {
      let j = i + 1;
      while (j < n && /[A-Za-z0-9_$]/.test(source[j])) j += 1;
      push('ident', source.slice(i, j), i, j);
      i = j;
      continue;
    }

    // Regex literal vs division.
    if (c === '/') {
      if (slashIsRegex()) {
        const j = scanRegex(i);
        if (j > i + 1) {
          push('regex', source.slice(i, j), i, j);
          i = j;
          continue;
        }
      }
      // Division (or `/=`): fall through to the punct table.
    }

    // Punctuation, longest match first. `?.` is one token (optional
    // chaining) unless a digit follows, in which case it is `?`
    // plus a numeric literal (`a?.5:3`).
    const three = source.slice(i, i + 3);
    const two = source.slice(i, i + 2);
    if (three === '...' || three === '===' || three === '!==' || three === '>>>'
      || three === '<<=' || three === '>>=' || three === '**=' || three === '??=') {
      push('punct', three, i, i + 3);
      i += 3;
      continue;
    }
    if (two === '?.' && !/[0-9]/.test(source[i + 2] || '')) {
      push('punct', '?.', i, i + 2);
      i += 2;
      continue;
    }
    if (two === '=>' || two === '==' || two === '!=' || two === '<=' || two === '>='
      || two === '&&' || two === '||' || two === '??' || two === '**' || two === '<<'
      || two === '>>' || two === '+=' || two === '-=' || two === '*=' || two === '/='
      || two === '%=' || two === '&=' || two === '|=' || two === '^=' || two === '++'
      || two === '--') {
      push('punct', two, i, i + 2);
      i += 2;
      continue;
    }
    // Any other single character is one punct token; template-frame
    // brace depth is tracked here for `{` / `}` in code.
    if (templateStack.length > 0) {
      const frame = templateStack[templateStack.length - 1];
      if (c === '{') frame.braceDepth += 1;
      else if (c === '}') frame.braceDepth -= 1;
    }
    push('punct', c, i, i + 1);
    i += 1;
  }
  return tokens;
}

// ---------------------------------------------------------------- matching

// Matching opener/closer index for every token (-1 when unmatched).
// Runs once over the token list; blanking never moves tokens, so
// the table stays valid through all passes.
function computeMatching(tokens) {
  const match = new Array(tokens.length).fill(-1);
  const stack = [];
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i];
    if (t.type !== 'punct') continue;
    if (OPENERS[t.value]) {
      stack.push(i);
    } else if (CLOSERS[t.value]) {
      if (stack.length && tokens[stack[stack.length - 1]].value === CLOSERS[t.value]) {
        const open = stack.pop();
        match[open] = i;
        match[i] = open;
      }
      // Unmatched closer: left at -1.
    }
  }
  return match;
}

// For every token: the number of openers enclosing it, and the index
// of the innermost enclosing `{` (-1 when none). Used by the class
// field rule: a field annotation sits directly inside the class
// body, i.e. its enclosing count is exactly one more than the class
// brace's own count.
function computeEnclosing(tokens) {
  const count = new Array(tokens.length).fill(0);
  const braceParent = new Array(tokens.length).fill(-1);
  let depth = 0;
  const braceStack = [];
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i];
    count[i] = depth;
    braceParent[i] = braceStack.length ? braceStack[braceStack.length - 1] : -1;
    if (t.type !== 'punct') continue;
    if (OPENERS[t.value]) {
      depth += 1;
      if (t.value === '{') braceStack.push(i);
    } else if (CLOSERS[t.value]) {
      if (depth > 0) depth -= 1;
      if (t.value === '}' && braceStack.length) braceStack.pop();
    }
  }
  return { count, braceParent };
}

// Which `{` tokens open a class body. A `class` keyword is followed
// by an optional name, an optional `extends` clause (which may hold
// parens), and then the body `{` at paren/bracket depth 0. A `class`
// that is a property name (`{ class() {} }`, `{ class: 1 }`,
// `x.class`) is not a keyword and is excluded.
function computeClassBodies(tokens) {
  const isClassBody = new Array(tokens.length).fill(false);
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i];
    if (t.type !== 'ident' || t.value !== 'class') continue;
    const prev = prevToken(tokens, i);
    if (prev && prev.type === 'punct' && prev.value === '.') continue;
    const next = nextToken(tokens, i);
    if (!next) continue;
    if (next.type === 'punct'
      && (next.value === ':' || next.value === '(' || next.value === ','
        || next.value === '}' || next.value === ';')) continue;
    let paren = 0;
    let bracket = 0;
    for (let j = i + 1; j < tokens.length; j += 1) {
      const u = tokens[j];
      if (u.type !== 'punct') continue;
      if (u.value === ';' || u.value === '}' || u.value === ','
        || u.value === '=' || u.value === ':') break;
      if (u.value === '(') paren += 1;
      else if (u.value === ')') { if (paren === 0) break; paren -= 1; }
      else if (u.value === '[') bracket += 1;
      else if (u.value === ']') { if (bracket === 0) break; bracket -= 1; }
      else if (u.value === '{' && paren === 0 && bracket === 0) {
        isClassBody[j] = true;
        break;
      }
    }
  }
  return isClassBody;
}

// `{ ... }` ranges of named import/export lists (`import { a as b }`,
// `export { a as b }`), where `as` is an alias, not a cast. The `{`
// must appear in the import/export header — before `from` / `;` and
// before any declaration keyword or `=` (so `export class A { }`,
// `export const x = { ... }`, and `export default { ... }` are never
// mistaken for a named list).
const HEADER_STOP_WORDS = new Set([
  'default', 'const', 'let', 'var', 'function', 'class', 'interface',
  'type', 'enum', 'namespace', 'declare', 'abstract', 'from',
]);
function computeImportExportBraces(tokens) {
  const inNamed = new Array(tokens.length).fill(false);
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i];
    if (t.type !== 'ident' || (t.value !== 'import' && t.value !== 'export')) continue;
    for (let j = i + 1; j < tokens.length; j += 1) {
      const u = tokens[j];
      if (u.type === 'ident' && HEADER_STOP_WORDS.has(u.value)) break;
      if (u.type === 'punct' && (u.value === ';' || u.value === '=')) break;
      if (u.type === 'punct' && u.value === '{') {
        let k = j;
        let d = 0;
        while (k < tokens.length) {
          if (tokens[k].type === 'punct') {
            if (OPENERS[tokens[k].value]) d += 1;
            else if (CLOSERS[tokens[k].value]) {
              d -= 1;
              if (d === 0) { inNamed[k] = true; break; }
            }
          }
          inNamed[k] = true;
          k += 1;
        }
        break;
      }
    }
  }
  return inNamed;
}

// ---------------------------------------------------------------- blanking

// Nearest non-blanked token before / after index `i` (exclusive).
function prevToken(tokens, i) {
  for (let j = i - 1; j >= 0; j -= 1) {
    if (!tokens[j].blanked) return tokens[j];
  }
  return null;
}
function nextToken(tokens, i) {
  for (let j = i + 1; j < tokens.length; j += 1) {
    if (!tokens[j].blanked) return tokens[j];
  }
  return null;
}
function nextIndex(tokens, i) {
  for (let j = i + 1; j < tokens.length; j += 1) {
    if (!tokens[j].blanked) return j;
  }
  return -1;
}
function prevIndex(tokens, i) {
  for (let j = i - 1; j >= 0; j -= 1) {
    if (!tokens[j].blanked) return j;
  }
  return -1;
}

function makeBlanker(tokens) {
  return {
    // Blank tokens [from, to] inclusive; returns the index just past `to`.
    range(from, to) {
      for (let k = from; k <= to && k < tokens.length; k += 1) tokens[k].blanked = true;
      return to + 1;
    },
  };
}

// Scan a type starting at token `from` (the first type token) and
// return the index of its last token, or -1 if the type is empty.
// A type is a run of tokens with balanced <>()[]{}; at depth 0 it
// ends before `= , ; { :` and before `=>` — except a `=>` that
// follows a `)` closed inside the type, which belongs to a function
// type (`(a: string) => void`). `>>` / `>>>` close two / three
// angle levels (nested generics tokenize as one token).
function scanTypeEnd(tokens, from) {
  const stack = [];
  let afterInternalCloseParen = false;
  let last = from - 1;
  for (let j = from; j < tokens.length; j += 1) {
    const t = tokens[j];
    if (t.blanked) continue;
    if (t.type !== 'punct') { afterInternalCloseParen = false; last = j; continue; }
    const v = t.value;
    // A `{` at depth 0 opens the function body after a return type
    // (`): T {`), it never opens an object type — stop before it.
    // But a `{` as the very first type token IS an object type
    // (`x: { a: string }`), and a `{` after `|` / `&` / `?` / `=>`
    // opens an object type inside a union or conditional type
    // (`A | { b: string }`), so only treat it as a terminator once
    // at least one type token has been scanned AND the previous
    // token can end a type (identifier, literal, `>`, `)`, `]`, `}`).
    // (Inside a type, the stack is non-empty and `{` is a real
    // object-type opener, handled by the branch below.)
    if (v === '{' && stack.length === 0 && last >= from) {
      const prev = tokens[last];
      const endsType = prev.type === 'ident' || prev.type === 'number'
        || prev.type === 'string' || prev.type === 'template'
        || (prev.type === 'punct' && (prev.value === '>' || prev.value === '>>'
          || prev.value === '>>>' || prev.value === ')' || prev.value === ']'
          || prev.value === '}'));
      if (endsType) return last;
    }
    if (v === '<' || v === '(' || v === '[' || v === '{') {
      stack.push(v);
      afterInternalCloseParen = false;
      last = j;
      continue;
    }
    if (v === '>' || v === '>>' || v === '>>>') {
      let closed = 0;
      while (closed < v.length && stack.length && stack[stack.length - 1] === '<') {
        stack.pop();
        closed += 1;
      }
      if (closed === 0) return last;
      afterInternalCloseParen = false;
      last = j;
      continue;
    }
    if (v === ')' || v === ']' || v === '}') {
      const open = CLOSERS[v];
      if (stack.length && stack[stack.length - 1] === open) {
        stack.pop();
        afterInternalCloseParen = v === ')';
        last = j;
        continue;
      }
      return last;
    }
    if (stack.length === 0) {
      if (v === '=' || v === ',' || v === ';' || v === '{' || v === ':') return last;
      if (v === '=>') {
        if (afterInternalCloseParen) {
          afterInternalCloseParen = false;
          last = j;
          continue;
        }
        return last;
      }
    }
    afterInternalCloseParen = false;
    last = j;
  }
  return last;
}

// Blank a type annotation: `blankFrom` is the `:` (or the `?`
// before it, or `as` / `satisfies`) token index, `typeFrom` the
// first type token. Returns the index just past the blanked span.
function blankType(tokens, blanker, blankFrom, typeFrom) {
  const end = scanTypeEnd(tokens, typeFrom);
  if (end < typeFrom) return blanker.range(blankFrom, blankFrom);
  return blanker.range(blankFrom, end);
}

// Find a `;` at depth 0 starting at token `from`, skipping nested
// groups; returns its index, or -1. Used for whole-statement
// blanking (`import type`, `export type`, `type` aliases).
function findSemicolon(tokens, from) {
  let depth = 0;
  for (let j = from; j < tokens.length; j += 1) {
    const t = tokens[j];
    if (t.blanked || t.type !== 'punct') continue;
    if (OPENERS[t.value]) depth += 1;
    else if (CLOSERS[t.value]) {
      if (depth === 0) return -1;
      depth -= 1;
    } else if (t.value === ';' && depth === 0) return j;
  }
  return -1;
}

// ---------------------------------------------------------------- passes

// Pass A — whole declarations: `import type` / `export type`
// statements, `interface` / `enum` / `namespace` declarations,
// `type` aliases, and `declare`.
function passDeclarations(tokens, match, blanker) {
  const STATEMENT_START = new Set([';', '{', '}']);
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i];
    if (t.blanked || t.type !== 'ident') continue;
    const prev = prevToken(tokens, i);
    const atStatementStart = !prev || STATEMENT_START.has(prev.value)
      || (prev.type === 'ident' && (prev.value === 'export' || prev.value === 'declare'));

    // `import type ...;` / `export type ...;` — blank the statement.
    if ((t.value === 'import' || t.value === 'export')) {
      const nt = nextToken(tokens, i);
      if (nt && nt.type === 'ident' && nt.value === 'type') {
        const semi = findSemicolon(tokens, i);
        i = semi === -1 ? blanker.range(i, tokens.length - 1) - 1
          : blanker.range(i, semi) - 1;
        continue;
      }
    }
    if (!atStatementStart) continue;

    // `interface Name ... { ... }`, `enum Name { ... }`,
    // `namespace Name ... { ... }` — blank to the matching `}`.
    if (t.value === 'interface' || t.value === 'enum' || t.value === 'namespace') {
      const nt = nextToken(tokens, i);
      if (!nt || nt.type !== 'ident') continue;
      for (let j = nextIndex(tokens, i); j !== -1; j = nextIndex(tokens, j)) {
        const u = tokens[j];
        if (u.type === 'punct' && u.value === '{') {
          const close = match[j];
          i = close === -1 ? blanker.range(i, j) - 1 : blanker.range(i, close) - 1;
          break;
        }
        if (u.type === 'punct' && u.value === ';') { i = blanker.range(i, j) - 1; break; }
      }
      continue;
    }

    // `type Name = ...;` / `type Name<T> = ...;` — blank to `;`.
    if (t.value === 'type') {
      const ni = nextIndex(tokens, i);
      if (ni === -1) continue;
      const name = tokens[ni];
      if (name.type !== 'ident') continue;
      const after = nextToken(tokens, ni);
      if (!after || after.type !== 'punct' || (after.value !== '=' && after.value !== '<')) continue;
      const semi = findSemicolon(tokens, i);
      i = semi === -1 ? blanker.range(i, tokens.length - 1) - 1
        : blanker.range(i, semi) - 1;
      continue;
    }

    // `declare ...`
    if (t.value === 'declare') {
      const nt = nextToken(tokens, i);
      if (!nt || nt.type !== 'ident') { i = blanker.range(i, i) - 1; continue; }
      // Whole declaration: module / namespace / global (to the
      // matching `}`), function (to `;`), class (to the `}`), and
      // const / let / var (to `;` — a bare `const x;` is not valid
      // JS, so the keyword alone is not enough).
      if (nt.value === 'module' || nt.value === 'namespace' || nt.value === 'global') {
        let done = false;
        for (let j = nextIndex(tokens, i); j !== -1; j = nextIndex(tokens, j)) {
          const u = tokens[j];
          if (u.type === 'punct' && u.value === '{') {
            const close = match[j];
            i = close === -1 ? blanker.range(i, j) - 1 : blanker.range(i, close) - 1;
            done = true;
            break;
          }
          if (u.type === 'punct' && u.value === ';') { i = blanker.range(i, j) - 1; done = true; break; }
        }
        if (!done) i = blanker.range(i, i) - 1;
        continue;
      }
      if (nt.value === 'function' || nt.value === 'const'
        || nt.value === 'let' || nt.value === 'var') {
        const semi = findSemicolon(tokens, i);
        i = semi === -1 ? blanker.range(i, tokens.length - 1) - 1
          : blanker.range(i, semi) - 1;
        continue;
      }
      if (nt.value === 'class'
        || (nt.value === 'abstract' && nextToken(tokens, nextIndex(tokens, i))
          && nextToken(tokens, nextIndex(tokens, i)).value === 'class')) {
        let done = false;
        for (let j = nextIndex(tokens, i); j !== -1; j = nextIndex(tokens, j)) {
          const u = tokens[j];
          if (u.type === 'punct' && u.value === '{') {
            const close = match[j];
            i = close === -1 ? blanker.range(i, j) - 1 : blanker.range(i, close) - 1;
            done = true;
            break;
          }
          if (u.type === 'punct' && u.value === ';') { i = blanker.range(i, j) - 1; done = true; break; }
        }
        if (!done) i = blanker.range(i, i) - 1;
        continue;
      }
      // Anything else after `declare` — the keyword alone; the
      // annotation passes strip the rest.
      i = blanker.range(i, i) - 1;
    }
  }
}

// Pass B — access modifiers and kindred bare words. Only when the
// word is standalone (not after `.` / `#`, not an object key, not a
// method name): it must be followed by an identifier (the member)
// or `#` (a private field name).
function passModifiers(tokens, blanker) {
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i];
    if (t.blanked || t.type !== 'ident' || !MODIFIER_WORDS.has(t.value)) continue;
    const prev = prevToken(tokens, i);
    if (prev && prev.type === 'punct' && (prev.value === '.' || prev.value === '#')) continue;
    const ni = nextIndex(tokens, i);
    if (ni === -1) continue;
    const next = tokens[ni];
    if (next.type === 'ident') { blanker.range(i, i); continue; }
    if (next.type === 'punct' && next.value === '#') blanker.range(i, i);
  }
}

// Pass C — `as` / `satisfies` casts, non-null postfix `!`,
// `implements` clauses, and generics in `extends` heritage.
function passCasts(tokens, match, inNamed, blanker) {
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i];
    if (t.blanked || t.type !== 'ident') continue;

    // `as Type` / `satisfies Type`: previous token ends an
    // expression, next token starts a type, and we are not inside a
    // named import/export list (where `as` is an alias).
    if ((t.value === 'as' || t.value === 'satisfies') && !inNamed[i]) {
      const prev = prevToken(tokens, i);
      const endsExpr = prev && (
        prev.type === 'ident' || prev.type === 'number' || prev.type === 'string'
        || prev.type === 'template' || prev.type === 'regex'
        || (prev.type === 'punct' && (prev.value === ')' || prev.value === ']'
          || prev.value === '}')));
      if (!endsExpr) continue;
      const ni = nextIndex(tokens, i);
      if (ni === -1) continue;
      const next = tokens[ni];
      const startsType = next.type === 'ident' || next.type === 'string'
        || next.type === 'number'
        || (next.type === 'punct' && (next.value === '{' || next.value === '('
          || next.value === '['));
      if (!startsType) continue;
      i = blankType(tokens, blanker, i, ni) - 1;
      continue;
    }

    // `implements A, B` — blank up to the class body `{`.
    if (t.value === 'implements') {
      const prev = prevToken(tokens, i);
      if (prev && prev.type === 'punct' && prev.value === '.') continue;
      for (let j = nextIndex(tokens, i); j !== -1; j = nextIndex(tokens, j)) {
        const u = tokens[j];
        if (u.type === 'punct' && u.value === '{') { i = blanker.range(i, j - 1) - 1; break; }
        if (u.type === 'punct' && u.value === ';') { i = blanker.range(i, j - 1) - 1; break; }
      }
      continue;
    }

    // `extends Y<T>` — blank the `<...>` heritage generic.
    if (t.value === 'extends') {
      let j = nextIndex(tokens, i);
      while (j !== -1) {
        const u = tokens[j];
        if (u.type === 'ident') { j = nextIndex(tokens, j); continue; }
        if (u.type === 'punct' && u.value === '.') { j = nextIndex(tokens, j); continue; }
        break;
      }
      if (j !== -1 && tokens[j].type === 'punct' && tokens[j].value === '<') {
        const end = findAngleClose(tokens, j);
        if (end !== -1) i = blanker.range(j, end) - 1;
      }
    }
  }

  // Non-null postfix `!`: preceded by an identifier / `)` / `]`
  // (an expression end) and not followed by `=`. A leading `!`
  // (`!x`, `!!x`) has an operator or opener before it and is kept.
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i];
    if (t.blanked || t.type !== 'punct' || t.value !== '!') continue;
    const prev = prevToken(tokens, i);
    if (!prev) continue;
    const endsExpr = (prev.type === 'ident')
      || (prev.type === 'punct' && (prev.value === ')' || prev.value === ']'));
    if (!endsExpr) continue;
    const next = nextToken(tokens, i);
    if (next && next.type === 'punct' && next.value === '=') continue;
    blanker.range(i, i);
  }
}

// Find the `>` (or `>>` / `>>>`) closing the `<` at index `from`.
// Returns the index of the closing token, or -1 when no close is
// found before a give-up token (`;`, unmatched `)` / `]` / `}` at
// depth 0, EOF, or 200 tokens out).
function findAngleClose(tokens, from) {
  let angle = 0;
  let paren = 0;
  let bracket = 0;
  let brace = 0;
  for (let j = from; j < tokens.length && j < from + 200; j += 1) {
    const t = tokens[j];
    if (t.blanked || t.type !== 'punct') continue;
    const v = t.value;
    if (v === '<') { angle += 1; continue; }
    if (v === '(') { paren += 1; continue; }
    if (v === '[') { bracket += 1; continue; }
    if (v === '{') { brace += 1; continue; }
    if (v === '>') {
      angle -= 1;
      if (angle === 0) return j;
      if (angle < 0) return -1;
      continue;
    }
    if (v === '>>' || v === '>>>') {
      angle -= v.length;
      if (angle === 0) return j;
      if (angle < 0) return -1;
      continue;
    }
    if (v === ')') { if (paren === 0) return -1; paren -= 1; continue; }
    if (v === ']') { if (bracket === 0) return -1; bracket -= 1; continue; }
    if (v === '}') { if (brace === 0) return -1; brace -= 1; continue; }
    if (v === ';' && paren === 0 && bracket === 0 && brace === 0) return -1;
  }
  return -1;
}

// Pass D1 — parameter lists and return types. A `(` is a parameter
// list when the token after its matching `)` is `{`, `=>`, or `:`
// (a body, an arrow, or a return type), and it does not follow
// `if` / `for` / `while` / `switch` / `catch` / `with` (condition
// parens end in `{` too, but hold no annotations).
function passParams(tokens, match, blanker) {
  const CONDITION_KEYWORDS = new Set(['if', 'for', 'while', 'switch', 'catch', 'with']);
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i];
    if (t.blanked || t.type !== 'punct' || t.value !== '(') continue;
    const close = match[i];
    if (close === -1) continue;
    const prev = prevToken(tokens, i);
    if (prev && prev.type === 'ident' && CONDITION_KEYWORDS.has(prev.value)) continue;
    const after = nextToken(tokens, close);
    if (!after || after.type !== 'punct'
      || (after.value !== '{' && after.value !== '=>' && after.value !== ':')) continue;
    processParamList(tokens, match, blanker, i, close);
    // Return type: `) : Type {` / `) : Type =>`. A `:` after a call
    // is a ternary colon, not a return type (`c ? f(0) : -1`), so
    // verify the type is followed by a body `{` or an arrow `=>`
    // before blanking it. (A `;` after the type would be an overload
    // or abstract signature; those are left alone — the file then
    // fails to parse and is skipped, the safe fallback.)
    if (after.value === ':') {
      const colonIdx = nextIndex(tokens, close);
      const typeFrom = nextIndex(tokens, colonIdx);
      if (typeFrom !== -1) {
        const typeEnd = scanTypeEnd(tokens, typeFrom);
        const afterType = nextToken(tokens, typeEnd);
        if (afterType && afterType.type === 'punct'
          && (afterType.value === '{' || afterType.value === '=>')) {
          blankType(tokens, blanker, colonIdx, typeFrom);
        }
      }
    }
  }
}

// State machine over one parameter list, tokens (open, close).
// Only `:` annotations and `?` optional markers are blanked; `:`
// inside a default value (ternary / object literal) is ignored
// because defaults are consumed whole.
function processParamList(tokens, match, blanker, open, close) {
  // Index just past `open`; `at` is the current token index.
  let at = open + 1;
  const nextSig = () => {
    while (at < tokens.length && tokens[at].blanked) at += 1;
    return at < tokens.length ? at : -1;
  };
  // Skip a balanced group starting at `at` (must be an opener);
  // returns the index just past its closer, or -1.
  const skipGroup = () => {
    const idx = nextSig();
    if (idx === -1) return -1;
    const c = match[idx];
    if (c === -1) return -1;
    at = c + 1;
    return at;
  };
  // Consume a default value / ternary expression: tokens until `,`
  // or `)` at this list's level (nested groups skipped whole).
  const skipExpression = () => {
    let depth = 0;
    for (;;) {
      const idx = nextSig();
      if (idx === -1 || idx >= close) return;
      const u = tokens[idx];
      if (u.type === 'punct') {
        if (OPENERS[u.value]) depth += 1;
        else if (CLOSERS[u.value]) {
          if (depth === 0) return;
          depth -= 1;
        } else if (depth === 0 && (u.value === ',' || u.value === ')')) return;
      }
      at = idx + 1;
    }
  };

  for (;;) {
    let idx = nextSig();
    if (idx === -1 || idx >= close) return;
    let u = tokens[idx];
    // `)` ends the list.
    if (u.type === 'punct' && u.value === ')') return;
    // Destructuring pattern `{...}` / `[...]` — skip whole, then a
    // `:` annotation or `=` default may follow.
    if (u.type === 'punct' && (u.value === '{' || u.value === '[')) {
      if (skipGroup() === -1) return;
    } else if (u.type === 'punct' && u.value === '...') {
      at = idx + 1;
      idx = nextSig();
      if (idx === -1 || idx >= close) return;
      at = idx + 1; // the rest identifier
    } else if (u.type === 'ident' || u.type === 'string' || u.type === 'number') {
      at = idx + 1;
    } else {
      // Anything else (e.g. `this`) — step over it.
      at = idx + 1;
      continue;
    }
    // After the parameter name / pattern: `?`, `:`, `=`, `,`, `)`.
    idx = nextSig();
    if (idx === -1 || idx >= close) return;
    u = tokens[idx];
    if (u.type === 'punct' && u.value === '?') {
      const afterQ = nextToken(tokens, idx);
      if (afterQ && afterQ.type === 'punct' && afterQ.value === ':') {
        const typeFrom = nextIndex(tokens, nextIndex(tokens, idx));
        if (typeFrom === -1) return;
        at = blankType(tokens, blanker, idx, typeFrom);
      } else if (afterQ && afterQ.type === 'punct'
        && (afterQ.value === ',' || afterQ.value === ')')) {
        // Bare optional marker (`a?, b` / `a?)`): blank the `?`.
        blanker.range(idx, idx);
        at = idx + 1;
      } else if (afterQ && afterQ.type === 'punct' && afterQ.value === '=') {
        // Optional marker with a default (`a? = 1`): blank the `?`,
        // then consume the default value whole.
        blanker.range(idx, idx);
        at = nextIndex(tokens, idx) + 1;
        skipExpression();
      } else {
        // Ternary `?` after a bare name (`(a ? b : c)` grouped in
        // a call that looks like a parameter list): consume the
        // whole expression, `:` included.
        at = idx + 1;
        skipExpression();
      }
    } else if (u.type === 'punct' && u.value === ':') {
      const typeFrom = nextIndex(tokens, idx);
      if (typeFrom === -1) return;
      at = blankType(tokens, blanker, idx, typeFrom);
    } else if (u.type === 'punct' && u.value === '=') {
      at = idx + 1;
      skipExpression();
    } else if (u.type === 'punct' && u.value === ',') {
      at = idx + 1;
      continue;
    } else if (u.type === 'punct' && u.value === ')') {
      return;
    } else {
      at = idx + 1;
    }
    // After an annotation or a default, expect `,` or `)`.
    idx = nextSig();
    if (idx === -1 || idx >= close) return;
    u = tokens[idx];
    if (u.type === 'punct' && u.value === ',') { at = idx + 1; continue; }
    if (u.type === 'punct' && u.value === ')') return;
    if (u.type === 'punct' && u.value === '=') {
      at = idx + 1;
      skipExpression();
      idx = nextSig();
      if (idx === -1 || idx >= close) return;
      u = tokens[idx];
      if (u.type === 'punct' && u.value === ',') { at = idx + 1; continue; }
      return;
    }
    // Unexpected token — step over it rather than stalling.
    at = idx + 1;
  }
}

// Pass D2 — variable declarations: `const` / `let` / `var` followed
// by declarators, each optionally annotated (`x: T`, `{...}: T`,
// `[...]: T`) and optionally initialized (`= ...`, skipped whole so
// `:` in object literals and ternaries is never mistaken for a type).
function passVarDecls(tokens, match, blanker) {
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i];
    if (t.blanked || t.type !== 'ident'
      || (t.value !== 'const' && t.value !== 'let' && t.value !== 'var')) continue;
    let at = i + 1;
    const nextSig = () => {
      while (at < tokens.length && tokens[at].blanked) at += 1;
      return at < tokens.length ? at : -1;
    };
    const skipInitializer = () => {
      let depth = 0;
      for (;;) {
        const idx = nextSig();
        if (idx === -1) { at = tokens.length; return; }
        const u = tokens[idx];
        if (u.type === 'punct') {
          if (OPENERS[u.value]) depth += 1;
          else if (CLOSERS[u.value]) {
            if (depth === 0) return;
            depth -= 1;
          } else if (depth === 0 && (u.value === ',' || u.value === ';')) return;
        }
        at = idx + 1;
      }
    };
    for (;;) {
      let idx = nextSig();
      if (idx === -1) break;
      const u = tokens[idx];
      if (u.type === 'ident') {
        at = idx + 1;
      } else if (u.type === 'punct' && (u.value === '{' || u.value === '[')) {
        const c = match[idx];
        if (c === -1) break;
        at = c + 1;
      } else break;
      // Optional `!` (definite assignment) was blanked in pass C;
      // an annotation may follow.
      idx = nextSig();
      if (idx === -1) break;
      if (tokens[idx].type === 'punct' && tokens[idx].value === ':') {
        const typeFrom = nextIndex(tokens, idx);
        if (typeFrom === -1) break;
        at = blankType(tokens, blanker, idx, typeFrom);
        idx = nextSig();
        if (idx === -1) break;
      }
      const v = tokens[idx];
      if (v.type === 'punct' && v.value === '=') {
        at = idx + 1;
        skipInitializer();
        idx = nextSig();
        if (idx === -1) break;
      }
      const w = tokens[idx];
      if (w.type === 'punct' && w.value === ',') { at = idx + 1; continue; }
      break;
    }
  }
}

// Pass D3 — class fields: a `:` directly inside a class body,
// after an identifier (or after `?` following one), starts a field
// type annotation.
function passClassFields(tokens, isClassBody, enclosing, blanker) {
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i];
    if (t.blanked || t.type !== 'punct' || t.value !== ':') continue;
    const brace = enclosing.braceParent[i];
    if (brace === -1 || !isClassBody[brace]) continue;
    if (enclosing.count[i] !== enclosing.count[brace] + 1) continue;
    const prev = prevToken(tokens, i);
    if (!prev) continue;
    let blankFrom = i;
    if (prev.type === 'ident') {
      // `name: Type`
    } else if (prev.type === 'punct' && prev.value === '?') {
      const before = prevToken(tokens, prevIndex(tokens, i));
      if (!before || before.type !== 'ident') continue;
      blankFrom = prevIndex(tokens, i);
    } else continue;
    const typeFrom = nextIndex(tokens, i);
    if (typeFrom === -1) continue;
    blankType(tokens, blanker, blankFrom, typeFrom);
  }
}

// Pass E — generics in value position: `<...>` after an identifier
// is stripped only when its closing `>` is followed by `(` —
// `foo<T>(...)`, `new Set<T>()`. A bare comparison (`a < b`) has no
// closing `>` followed by `(` and is left alone. The `<` must also
// sit directly against the identifier (no whitespace): a spaced
// `<` is a comparison (`a < b>(c)` would otherwise lose its
// operator and become a call — coordinator second pass, r167), and
// real generic calls are written without the space.
function passValueGenerics(tokens, blanker) {
  for (let i = 0; i < tokens.length; i += 1) {
    const t = tokens[i];
    if (t.blanked || t.type !== 'punct' || t.value !== '<') continue;
    const prev = prevToken(tokens, i);
    if (!prev || prev.type !== 'ident') continue;
    if (t.start !== prev.end) continue;
    const end = findAngleClose(tokens, i);
    if (end === -1) continue;
    const after = nextToken(tokens, end);
    if (!after || after.type !== 'punct' || after.value !== '(') continue;
    i = blanker.range(i, end) - 1;
  }
}

// ---------------------------------------------------------------- entry

// Strip TypeScript-only syntax from `source`, returning a string of
// the SAME length with the SAME newlines (stripped characters become
// spaces, newlines are kept). Never throws on malformed input: every
// scan is bounded and gives up gracefully, leaving the text alone.
function stripTypeScript(source) {
  if (typeof source !== 'string') return source;
  const tokens = tokenize(source);
  if (!tokens.length) return source;
  const match = computeMatching(tokens);
  const enclosing = computeEnclosing(tokens);
  const isClassBody = computeClassBodies(tokens);
  const inNamed = computeImportExportBraces(tokens);
  const blanker = makeBlanker(tokens);
  passDeclarations(tokens, match, blanker);
  passModifiers(tokens, blanker);
  passCasts(tokens, match, inNamed, blanker);
  passParams(tokens, match, blanker);
  passVarDecls(tokens, match, blanker);
  passClassFields(tokens, isClassBody, enclosing, blanker);
  passValueGenerics(tokens, blanker);
  const chars = source.split('');
  for (const t of tokens) {
    if (!t.blanked) continue;
    for (let k = t.start; k < t.end; k += 1) {
      if (chars[k] !== '\n' && chars[k] !== '\r') chars[k] = ' ';
    }
  }
  return chars.join('');
}

module.exports = { stripTypeScript };
