// Enclosing TypeScript / JavaScript function name for a match
// line (round 165, G-14): the regex-layer TypeScript
// detector emits `enclosing_function` on each finding so a
// finding can be triaged by function name without opening the
// file, and so the harness name-text path can match a label by
// the name the detector itself reports.
//
// The scan mirrors the care of the Rust helper
// (src/detection/rust-enclosing-function.js, round 160): the
// same stack of open frames, the same pending body-less
// handling, and the same line blanking — string contents,
// template literals, `//` comments, and `/* ... */` block
// comments never yield a definition and never move the brace
// count. TypeScript adds three shapes the Rust helper never
// meets, all handled here:
//   - Return-type annotations: a definition's body brace may
//     follow `): <Type> {`, where the type can span lines and
//     can hold generics (`Promise<Map<string, number>>`),
//     unions, and object literals (`{ a: string }`). The
//     type scan tracks angle, brace, and paren depth and
//     tells an object-type brace apart from the body brace
//     by looking past the object type's close.
//   - Multi-line parameter lists holding object types: the
//     braces of a parameter object type (`payment: {
//     currency: string; }`) belong to the enclosing frame
//     while the definition is pending, never to the pending
//     function — they open and close inside the parameter
//     list, so the pending frame opens only at the body
//     brace line.
//   - Arrow functions assigned to a name (`const f =
//     async (x) => { ... }`, class fields `f = (x) => {}`),
//     named function expressions (`f = function (x) {}`),
//     and class methods with visibility / async / get / set
//     modifiers (`public async f(`, `get f() {`).
//
// A definition is a name followed by a parameter list whose
// closing paren is followed — on the same line — by `{`, or
// by a return type and then `{`. A bare call followed by a
// block on the same line (`foo(x) {}`) reads as a definition:
// the shape is rare in real code and the scanner has no
// parser to tell the two apart. A function type in a
// parameter list (`cb: (x: number) => void`) is never a
// definition: the `=>` after the closing paren fails the
// post-paren check. Anonymous functions (`function (x) {}`,
// `async (x) => {}`) yield no span; code inside them is
// attributed to the enclosing named function, which is the
// innermost name the detector needs.
//
// Two deliberate differences from the harness span parser
// (scripts/measure-recall.cjs, `parseRustFunctionSpans`,
// round 159), both in the direction of a correct enclosing
// name (the harness location path is a separate OR branch
// and does not read this module, so the two never have to
// agree line for line):
// - A one-line function `function f() { ... }` opens and
//   closes on its own definition line and yields a span with
//   start == end == the definition line.
// - Nested functions are tracked on a stack, so a match
//   inside a nested function reports the innermost name,
//   not the outer one.
//
// No I/O, no imports from scripts/ (the detectors must stay
// self-contained): the line blanker and the definition
// patterns are carried here in full. Node stdlib only.
// Synchronous, deterministic.
'use strict';

// Keywords that can never be a function name. `async`,
// `get`, and `set` are modifiers, not names, when they sit
// before a name; `function` is handled by its own pattern.
const NAME_KEYWORDS = new Set([
  'if', 'for', 'while', 'switch', 'catch', 'return', 'typeof',
  'new', 'delete', 'void', 'in', 'of', 'instanceof', 'case',
  'do', 'else', 'with', 'function', 'class', 'extends', 'super',
  'this', 'yield', 'await', 'import', 'export', 'from', 'let',
  'const', 'var', 'debugger', 'try', 'finally', 'throw',
  'async', 'static', 'get', 'set', 'declare', 'override',
  'abstract', 'readonly', 'public', 'private', 'protected',
  'namespace', 'interface', 'type', 'enum',
]);

// Words before which a `/` starts a regex literal rather
// than a division: the previous token is an operator or a
// keyword that expects a value.
const REGEX_KEYWORDS = new Set([
  'return', 'typeof', 'case', 'in', 'of', 'new', 'delete',
  'void', 'instanceof', 'yield', 'await', 'throw', 'else', 'do',
]);

// Identifier characters in TypeScript / JavaScript.
function isIdentChar(ch) {
  return ch !== undefined
    && ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
      || (ch >= '0' && ch <= '9') || ch === '_' || ch === '$');
}

function isIdentStart(ch) {
  return ch !== undefined
    && ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
      || ch === '_' || ch === '$');
}

// Scan one TypeScript / JavaScript source line, returning the
// line with string contents, template literals, regex
// literals, and comments blanked (`code`) and the net brace
// count outside strings, templates, regex literals, and
// comments (`delta`). The blanking is column-preserving
// (every blanked character becomes a space), so columns in
// `code` match columns in the source line.
//
// The state carries a mode stack across lines: block
// comments and template literals span lines, so their frames
// persist; single- and double-quoted strings never span
// lines (an unterminated string is dropped at end of line,
// mirroring the Rust helper), and a line comment ends at the
// newline. Frames:
//   { mode: 'block-comment' }
//   { mode: 'template' }
//   { mode: 'template-expr', depth } — code inside `${ ... }`;
//     braces count; a `}` at depth 0 returns to the template.
//   { mode: 'string', quote } — `'` or `"`, one line only.
//   { mode: 'regex', inClass } — a `/.../` literal; a `/`
//     inside a `[...]` class does not end it.
// A `/` starts a regex when the previous significant token
// is an operator, an opening delimiter, a keyword that
// expects a value, or the start of the file; after a value
// (an identifier, a number, a closing `)` / `]`, a string,
// a template, or a regex) it is division. A value-ending
// frame sets the previous-significant marker to 'v' when it
// closes, so a `/` after a string or template reads as
// division. Braces inside a template `${ ... }` expression
// are real code braces and count; the literal text of a
// template never counts. A brace inside a blanked region
// (a string, a regex such as `/0x[0-9a-fA-F]{64}/`, a
// comment) never counts.
function scanTsLine(line, state) {
  let code = '';
  let delta = 0;
  // Previous significant code character ('v' stands for a
  // value: a closed string / template / regex, a number, an
  // identifier) and previous identifier word, for the
  // regex-vs-division decision. Both reset per line except
  // across a spanning frame, where the frame itself decides.
  let prevSig = state.prevSig === undefined ? null : state.prevSig;
  let prevWord = state.prevWord === undefined ? null : state.prevWord;
  let word = '';
  const stack = state.stack;

  function emit(ch) {
    if (isIdentChar(ch)) {
      word += ch;
    } else {
      if (word !== '') {
        prevWord = word;
        prevSig = 'v';
        word = '';
      }
      if (ch !== ' ' && ch !== '\t' && ch !== '\r') prevSig = ch;
    }
    code += ch;
  }

  function blank() {
    if (word !== '') {
      prevWord = word;
      prevSig = 'v';
      word = '';
    }
    code += ' ';
  }

  function top() {
    return stack.length === 0 ? null : stack[stack.length - 1];
  }

  let i = 0;
  while (i < line.length) {
    const ch = line[i];
    const next = line[i + 1];
    const frame = top();

    if (frame !== null && frame.mode === 'block-comment') {
      if (ch === '*' && next === '/') {
        stack.pop();
        blank();
        blank();
        i += 2;
      } else {
        blank();
        i += 1;
      }
      continue;
    }
    if (frame !== null && frame.mode === 'string') {
      if (ch === '\\') {
        blank();
        if (i + 1 < line.length) blank();
        i += 2;
        continue;
      }
      if (ch === frame.quote) {
        stack.pop();
        blank();
        prevSig = 'v';
        prevWord = null;
        i += 1;
        continue;
      }
      blank();
      i += 1;
      continue;
    }
    if (frame !== null && frame.mode === 'regex') {
      if (ch === '\\') {
        blank();
        if (i + 1 < line.length) blank();
        i += 2;
        continue;
      }
      if (ch === '[') frame.inClass = true;
      else if (ch === ']') frame.inClass = false;
      else if (ch === '/' && !frame.inClass) {
        stack.pop();
        blank();
        prevSig = 'v';
        prevWord = null;
        i += 1;
        continue;
      }
      blank();
      i += 1;
      continue;
    }
    if (frame !== null && frame.mode === 'template') {
      if (ch === '\\') {
        blank();
        if (i + 1 < line.length) blank();
        i += 2;
        continue;
      }
      if (ch === '`') {
        stack.pop();
        blank();
        prevSig = 'v';
        prevWord = null;
        i += 1;
        continue;
      }
      if (ch === '$' && next === '{') {
        stack.push({ mode: 'template-expr', depth: 0 });
        emit('{');
        i += 2;
        continue;
      }
      blank();
      i += 1;
      continue;
    }
    if (frame !== null && frame.mode === 'template-expr') {
      if (ch === '{') {
        frame.depth += 1;
        emit('{');
        delta += 1;
        i += 1;
        continue;
      }
      if (ch === '}') {
        if (frame.depth === 0) {
          stack.pop();
          blank();
          i += 1;
          continue;
        }
        frame.depth -= 1;
        emit('}');
        delta -= 1;
        i += 1;
        continue;
      }
      // Any other character falls through to code handling
      // below (strings, templates, regexes, comments nest
      // inside an expression exactly as in code).
    }

    // Code mode (no frame, or inside a template expression).
    if (ch === '/' && next === '/') break;
    if (ch === '/' && next === '*') {
      stack.push({ mode: 'block-comment' });
      blank();
      blank();
      i += 2;
      continue;
    }
    if (ch === '"' || ch === "'") {
      stack.push({ mode: 'string', quote: ch });
      blank();
      i += 1;
      continue;
    }
    if (ch === '`') {
      stack.push({ mode: 'template' });
      blank();
      i += 1;
      continue;
    }
    if (ch === '/') {
      const regex = prevWord !== null && REGEX_KEYWORDS.has(prevWord)
        || prevSig === null
        || (prevSig !== 'v' && !isIdentChar(prevSig) && prevSig !== ')' && prevSig !== ']');
      if (regex) {
        stack.push({ mode: 'regex', inClass: false });
        blank();
        i += 1;
        continue;
      }
      emit('/');
      i += 1;
      continue;
    }
    if (ch === '{') delta += 1;
    else if (ch === '}') delta -= 1;
    emit(ch);
    i += 1;
  }

  // A single- or double-quoted string never spans lines: an
  // unterminated string frame is dropped at end of line. A
  // regex literal likewise cannot span lines. Template and
  // block-comment frames persist; a template-expression frame
  // persists with the template frame below it.
  while (stack.length > 0) {
    const frame = top();
    if (frame.mode === 'string' || frame.mode === 'regex') stack.pop();
    else break;
  }
  if (word !== '') {
    prevWord = word;
    prevSig = 'v';
  }
  state.prevSig = prevSig;
  state.prevWord = prevWord;
  return { code, delta };
}

// Net brace count of blanked code text.
function netBraces(text) {
  let depth = 0;
  for (let index = 0; index < text.length; index += 1) {
    if (text[index] === '{') depth += 1;
    else if (text[index] === '}') depth -= 1;
  }
  return depth;
}

// Find the index of the `)` matching the `(` at `openIndex`
// in the blanked code lines starting at `startLine`
// (0-based), or null when no match exists. Parentheses in
// strings, templates, regex literals, and comments are
// already blanked, so plain counting works.
function findMatchingParen(codeLines, startLine, openIndex) {
  let depth = 0;
  for (let line = startLine; line < codeLines.length; line += 1) {
    const text = codeLines[line];
    const from = line === startLine ? openIndex : 0;
    for (let col = from; col < text.length; col += 1) {
      if (text[col] === '(') depth += 1;
      else if (text[col] === ')') {
        depth -= 1;
        if (depth === 0) return { line, col };
      }
    }
  }
  return null;
}

// Skip whitespace (spaces, tabs, carriage returns) forward
// from (line, col) over the blanked code lines. Returns the
// first non-whitespace position, or null at end of input.
function skipWhitespace(codeLines, line, col) {
  let l = line;
  let c = col;
  while (l < codeLines.length) {
    while (c < codeLines[l].length) {
      const ch = codeLines[l][c];
      if (ch !== ' ' && ch !== '\t' && ch !== '\r') return { line: l, col: c };
      c += 1;
    }
    l += 1;
    c = 0;
  }
  return null;
}

// From the closing paren of a candidate signature, decide
// whether a function body follows and where its `{` sits.
// Returns { line, col } (0-based) of the body brace, or null.
//   - `{` directly after the paren, on the same line as the
//     paren, is the body brace.
//   - `:` starts a return-type annotation: scan forward
//     tracking angle, brace, and paren depth; a `{` at depth
//     zero is the body brace unless the text past its
//     matching `}` opens another `{` — then the first brace
//     was an object type and the second is the body. A `;`,
//     `,`, `)`, `.`, or `=` at depth zero ends the scan with
//     no body (a declaration, a call, or a function type).
function bodyBraceAfterParen(codeLines, closeLine, closeCol) {
  const first = skipWhitespace(codeLines, closeLine, closeCol + 1);
  if (first === null) return null;
  if (codeLines[first.line][first.col] === '{') {
    if (first.line !== closeLine) return null;
    return first;
  }
  if (codeLines[first.line][first.col] !== ':') return null;
  let angle = 0;
  let brace = 0;
  let paren = 0;
  let line = first.line;
  let col = first.col + 1;
  while (line < codeLines.length) {
    const text = codeLines[line];
    while (col < text.length) {
      const ch = text[col];
      if (ch === '<' && brace === 0 && paren === 0) angle += 1;
      else if (ch === '>' && brace === 0 && paren === 0 && angle > 0) angle -= 1;
      else if (ch === '(') paren += 1;
      else if (ch === ')') paren -= 1;
      else if (ch === '{') {
        if (angle === 0 && brace === 0 && paren === 0) {
          // Candidate body brace — or an object type. Look
          // past its matching close for a second `{`.
          const close = findMatchingBrace(codeLines, line, col);
          if (close === null) return { line, col };
          const after = skipWhitespace(codeLines, close.line, close.col + 1);
          if (after !== null && codeLines[after.line][after.col] === '{') {
            return after;
          }
          return { line, col };
        }
        brace += 1;
      } else if (ch === '}') {
        if (brace > 0) brace -= 1;
      } else if ((ch === ';' || ch === ',' || ch === ')' || ch === '.' || ch === '=') && angle === 0 && brace === 0 && paren === 0) {
        return null;
      }
      col += 1;
    }
    line += 1;
    col = 0;
  }
  return null;
}

// Find the index of the `}` matching the `{` at
// (startLine, openCol) over the blanked code lines, or null.
function findMatchingBrace(codeLines, startLine, openCol) {
  let depth = 0;
  for (let line = startLine; line < codeLines.length; line += 1) {
    const text = codeLines[line];
    const from = line === startLine ? openCol : 0;
    for (let col = from; col < text.length; col += 1) {
      if (text[col] === '{') depth += 1;
      else if (text[col] === '}') {
        depth -= 1;
        if (depth === 0) return { line, col };
      }
    }
  }
  return null;
}

// From the closing paren of an arrow assignment, decide
// whether `=> {` follows. Returns the body brace position,
// or null. The `{` must follow the `=>` before any other
// token (a `;` or any other character ends the scan).
function bodyBraceAfterArrow(codeLines, closeLine, closeCol) {
  const eq = skipWhitespace(codeLines, closeLine, closeCol + 1);
  if (eq === null || codeLines[eq.line][eq.col] !== '=') return null;
  const gt = skipWhitespace(codeLines, eq.line, eq.col + 1);
  if (gt === null || codeLines[gt.line][gt.col] !== '>') return null;
  const brace = skipWhitespace(codeLines, gt.line, gt.col + 1);
  if (brace === null || codeLines[brace.line][brace.col] !== '{') return null;
  return brace;
}

// The text before a candidate name on its line, trimmed of
// trailing whitespace: a definition context ends the line
// start, a block delimiter, an assignment, a colon, or a
// modifier keyword. A name preceded by `.` (a member call),
// `(` (a call in an expression), or `return` (a returned
// call) is never a definition.
function definitionContextBefore(line, nameCol) {
  const before = line.slice(0, nameCol).replace(/\s+$/, '');
  if (before === '') return true;
  const last = before[before.length - 1];
  if (last === '{' || last === '}' || last === ';' || last === ',' || last === '=' || last === ':') return true;
  const wordMatch = /([A-Za-z_$][A-Za-z0-9_$]*)$/.exec(before);
  if (wordMatch === null) return false;
  return NAME_KEYWORDS.has(wordMatch[1]) && wordMatch[1] !== 'return';
}

// Find one function definition starting on codeLines[lineIdx]
// (0-based), or null. Arrow assignments, named function
// expressions, function declarations, and plain / method
// definitions are tried in that order; the first candidate
// whose parameter list is followed by a body brace wins. A
// candidate whose name is a keyword never wins.
function findDefinition(codeLines, lineIdx) {
  const line = codeLines[lineIdx];

  // Arrow assignment: `const NAME = async (params) => {`,
  // `let NAME = (params) => {`, `NAME = (params) => {`
  // (a class field or a plain assignment).
  const arrow = /(?:^|[;{])\s*(?:export\s+)?(?:(?:const|let|var)\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?\(/.exec(line);
  if (arrow !== null && !NAME_KEYWORDS.has(arrow[1])) {
    const openCol = arrow.index + arrow[0].length - 1;
    const close = findMatchingParen(codeLines, lineIdx, openCol);
    if (close !== null) {
      const body = bodyBraceAfterArrow(codeLines, close.line, close.col);
      if (body !== null) return { name: arrow[1], bodyLine: body.line, bodyCol: body.col };
    }
  }

  // Named function expression: `NAME = async function (params) {`.
  const funcExpr = /([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s+)?function\s*\*?\s*(?:[A-Za-z_$][A-Za-z0-9_$]*)?\s*\(/.exec(line);
  if (funcExpr !== null && !NAME_KEYWORDS.has(funcExpr[1])) {
    const openCol = funcExpr.index + funcExpr[0].length - 1;
    const close = findMatchingParen(codeLines, lineIdx, openCol);
    if (close !== null) {
      const body = bodyBraceAfterParen(codeLines, close.line, close.col);
      if (body !== null) return { name: funcExpr[1], bodyLine: body.line, bodyCol: body.col };
    }
  }

  // Function declaration: `export async function NAME (params) {`,
  // `function NAME (params): Type {`.
  const funcDecl = /(?:^|[;{])\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/.exec(line);
  if (funcDecl !== null && !NAME_KEYWORDS.has(funcDecl[1])) {
    const openCol = funcDecl.index + funcDecl[0].length - 1;
    const close = findMatchingParen(codeLines, lineIdx, openCol);
    if (close !== null) {
      const body = bodyBraceAfterParen(codeLines, close.line, close.col);
      if (body !== null) return { name: funcDecl[1], bodyLine: body.line, bodyCol: body.col };
    }
  }

  // Plain / method definition: `NAME (params) {`, `public
  // async NAME (params): Type {`, `get NAME () {`. Every
  // `NAME (` on the line is tried left to right; a call
  // fails the post-paren check (`;`, `)`, `.`, `,`, `=`
  // after the closing paren) and the scan moves on.
  const candidate = /\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/g;
  let match;
  while ((match = candidate.exec(line)) !== null) {
    const name = match[1];
    if (NAME_KEYWORDS.has(name)) continue;
    if (!definitionContextBefore(line, match.index)) continue;
    const openCol = line.indexOf('(', match.index);
    const close = findMatchingParen(codeLines, lineIdx, openCol);
    if (close === null) continue;
    const body = bodyBraceAfterParen(codeLines, close.line, close.col);
    if (body !== null) return { name, bodyLine: body.line, bodyCol: body.col };
  }
  return null;
}

// Derive function spans from TypeScript / JavaScript source:
// one { name, start, end } per function definition with a
// body, where start is the 1-based line of the definition and
// end is the 1-based line of its closing brace (start == end
// for a one-line function). A definition that never opens a
// brace (a declaration, an overload signature, a function
// type) yields no span. The brace of a definition line
// belongs to the new definition, not to any frame already
// open; braces before the body brace on the definition and
// parameter lines (object types in parameters, default
// values) belong to the enclosing frame, and any other line's
// net brace count belongs to the innermost open frame.
function parseTsFunctionSpans(content) {
  if (typeof content !== 'string' || content === '') return [];
  const lines = content.split('\n');
  const state = { stack: [] };
  const scanned = lines.map((line) => scanTsLine(line, state));
  const codeLines = scanned.map((entry) => entry.code);
  const spans = [];
  const stack = [];
  let pending = null;

  function closeFrame(frame, endLine) {
    spans.push({ name: frame.name, start: frame.start, end: endLine });
  }

  // Apply a net brace delta to the innermost open frame,
  // closing it when its depth reaches zero. A delta with no
  // open frame (a class / object / block brace outside any
  // function) moves no frame.
  function applyDelta(delta, lineNo) {
    if (stack.length === 0 || delta === 0) return;
    const top = stack[stack.length - 1];
    top.depth += delta;
    if (top.depth <= 0) {
      stack.pop();
      closeFrame(top, lineNo);
    }
  }

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const code = codeLines[i];
    if (pending !== null) {
      if (lineNo - 1 === pending.bodyLine) {
        // The body brace line: braces before it belong to
        // the enclosing frame; the brace itself and after
        // belong to the new frame.
        applyDelta(netBraces(code.slice(0, pending.bodyCol)), lineNo);
        const postDelta = netBraces(code.slice(pending.bodyCol));
        if (postDelta > 0) {
          stack.push({ name: pending.name, start: pending.start, depth: postDelta });
        } else {
          // Opens and closes on its own line: a one-line
          // function body.
          closeFrame({ name: pending.name, start: pending.start }, lineNo);
        }
        pending = null;
        continue;
      }
      // A parameter line: its braces belong to the
      // enclosing frame.
      applyDelta(scanned[i].delta, lineNo);
      continue;
    }
    const def = findDefinition(codeLines, i);
    if (def !== null) {
      if (def.bodyLine === i) {
        applyDelta(netBraces(code.slice(0, def.bodyCol)), lineNo);
        const postDelta = netBraces(code.slice(def.bodyCol));
        if (postDelta > 0) {
          stack.push({ name: def.name, start: lineNo, depth: postDelta });
        } else {
          closeFrame({ name: def.name, start: lineNo }, lineNo);
        }
      } else {
        // The definition line's own braces (parameter
        // object types, default values) belong to the
        // enclosing frame; the body opens later.
        applyDelta(scanned[i].delta, lineNo);
        pending = { name: def.name, start: lineNo, bodyLine: def.bodyLine, bodyCol: def.bodyCol };
      }
      continue;
    }
    applyDelta(scanned[i].delta, lineNo);
  }
  return spans;
}

// The enclosing function name for a 1-based match line in a
// precomputed span list (see parseTsFunctionSpans), or null
// when the line sits outside every span. With nested
// functions the innermost name wins. Detectors compute the
// spans once per record and call this per match line, so a
// long file is scanned once, not once per line.
function enclosingFunctionInSpans(spans, lineNumber) {
  if (!Array.isArray(spans) || !Number.isInteger(lineNumber) || lineNumber < 1) return null;
  let best = null;
  for (const span of spans) {
    if (!span || typeof span.start !== 'number' || typeof span.end !== 'number') continue;
    if (lineNumber < span.start || lineNumber > span.end) continue;
    if (best === null || span.start > best.start
      || (span.start === best.start && span.end < best.end)) {
      best = span;
    }
  }
  return best === null ? null : best.name;
}

// The enclosing function name for a 1-based match line in
// TypeScript / JavaScript source, or null when the line sits
// outside every function body (a top-level item, a comment,
// or a line the span scan cannot place). With nested
// functions the innermost name wins. A non-string content,
// or a line number outside the file, yields null — never a
// throw.
function enclosingTsFunction(content, lineNumber) {
  if (typeof content !== 'string' || content === '') return null;
  return enclosingFunctionInSpans(parseTsFunctionSpans(content), lineNumber);
}

module.exports = { enclosingTsFunction, enclosingFunctionInSpans, parseTsFunctionSpans, scanTsLine };
module.exports.enclosingTsFunction = enclosingTsFunction;
module.exports.enclosingFunctionInSpans = enclosingFunctionInSpans;
module.exports.parseTsFunctionSpans = parseTsFunctionSpans;
module.exports.scanTsLine = scanTsLine;
