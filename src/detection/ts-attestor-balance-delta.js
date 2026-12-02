// First TypeScript detector (round 165, Track A, G-14):
// ts-attestor-balance-delta.
//
// An attestor function that collects order-id tokens from a
// transaction, only warns when more than one order id is
// present, and then returns the recipient's whole balance
// delta lets one payment be claimed once per order it names.
// The shape is pinned by the Relay N1 label
// (`corpus/relay/n1/solana-vm-index.ts`, function
// `getSolverPaidAmount`, lines 550-673): the memo scan
// collects every order-id-shaped token into
// `referencedOrderIds` (`:596-610`, regex
// `ORDER_ID_SCAN_REGEX` at `:54`, `/0x[0-9a-fA-F]{64}/g`);
// the multi-order case only warns (`:618-630`,
// `if (referencedOrderIds.size > 1) { logger.warn(...)}`);
// the SOL branch then returns the full balance delta
// (`:641`, `return BigInt(postBalance) -
// BigInt(preBalance)`) and the SPL branch returns
// `postAmount - preAmount` (`:671`). Nothing splits the
// delta, binds the amount to one order, or rejects the
// transaction.
//
// The detector is a regex scan of operator-supplied local
// text, in the same shape as the Rust regex detectors
// (round 143): it scans the `content` string of a local
// input record — text the operator already holds (for
// example TypeScript source captured in the lab) and hands
// to `sentinel detect --detector ts-attestor-balance-delta
// --input <record.json>`. It never reads a file itself,
// never makes a request, and never executes the code it
// scans: a match proves the three-part shape is present in
// the supplied text; it does not prove the named orders are
// live claims, or that the delta is reachable with
// attacker-controlled input. Every finding therefore carries
// the default confidence `potential`, and exploitability must
// be verified out of band before reporting. There is no JS
// parse path: the file is TypeScript and the JavaScript
// parser rejects `import type`, so a parse step would add
// nothing — parse success alone is not a catch (G-16).
//
// THE SHAPE (all three parts inside ONE function, bounded
// by the string/comment-aware brace matching of
// ts-enclosing-function.js):
//   (a) an order-id collection: a Set or array whose name
//       holds `orderId` (case-insensitive) and that receives
//       `.add(` / `.push(` inside the function, filled by
//       either a `matchAll` over a hex-64 order-id regex
//       (a literal `/0x[0-9a-fA-F]{64}/` or a named constant
//       defined as one in the file) or a loop scan over memo
//       / instruction data whose body fills the collection;
//   (b) a warn-only multi-order branch: `if (<collection>
//       .size > 1)` (or `.length > 1`, or `>= 2`) whose
//       branch holds a `logger.warn` / `console.warn` /
//       `log.warn` call and no rejection — no `throw`, no
//       `return`, no `externalError` call in the branch;
//   (c) a full balance-delta return AFTER the warn branch:
//       `return BigInt(post...) - BigInt(pre...)` or
//       `return postAmount - preAmount` — a post-minus-pre
//       subtraction over identifiers holding `balance` or
//       `amount` — with no rejection and no per-order split
//       between the warn branch and the return: no `throw`,
//       no `externalError` call, no `return` of anything but
//       a zero literal, no division of the delta by a count
//       or size, and no binding of the amount to one order.
// One finding per function; the evidence pins the
// collection line, the warn line, and the return line, and
// the description names the function.
//
// DELIBERATE SCOPE NARROWING (read this first): each part
// alone is NOT flagged. A collection with no warn branch
// and no delta return is ordinary bookkeeping; a warn
// branch with no delta return changes nothing about a
// payment; a delta return with no multi-order collection
// is a single-order payment. A multi-order branch that
// rejects (throw / early return) is the fixed shape, not
// the flaw, and stays silent; a delta divided by the order
// count, or bound to one order, is a split, not a full
// credit, and stays silent. The detector cannot know
// whether the collected tokens are live order ids, whether
// the delta is ever paid out, or whether a later check
// outside the function rejects the transaction — all three
// need review out of band.
//
// LANGUAGE GATE (round 165, G-14): the record is refused
// (skipped, reason `language-mismatch`) when its `language`
// is set and not TypeScript / JavaScript, or its `filename`
// does not end in `.ts` / `.tsx` / `.js` / `.mjs` / `.cjs` /
// `.jsx` — see ts-language-gate.js. A record carrying
// neither signal scans as written.
//
// Safety properties (tested, not assumed):
// - A finding carries only the matched fragments (the
//   `if (...size > 1)` condition and the return
//   expression), never whole source lines: a line could
//   hold adjacent sensitive data, and the match itself is
//   the evidence.
// - `finding_id` is deterministic:
//   `ts-attestor-balance-delta-` + the first 16 hex chars
//   of SHA-256
//   (`ts-attestor-balance-delta:<function>:<collectionLine>:
//   <warnLine>:<returnLine>`). The same function with the
//   shape at different lines is a different finding.
// - Each finding carries the enclosing function name: the
//   evidence entry holds `enclosing_function` and the
//   description names the function, so a finding can be
//   triaged by name without opening the file.
// - One finding per function per record; at most
//   MAX_FINDINGS_PER_RECORD (100) findings per record;
//   further matches are dropped and the drop is recorded
//   in `errors` so a truncated scan is visible, never
//   silent.
// - Content over MAX_CONTENT_CHARS (1,000,000) is skipped,
//   not scanned; the CLI already bounds the input file to
//   10 MiB, this bound keeps the scan itself bounded.
// - A record without a non-empty string `content` is counted
//   in `skipped` with its error recorded, never thrown; a
//   bad record never aborts a batch. A non-object input
//   throws DETECTOR_INVALID_INPUT, exactly like the stub
//   detector.
// - Batch records `{ tool, results: [...] }` follow the stub
//   convention: the batch `tool`, when present, is forced as
//   `discovery_tool` on every finding; otherwise the finding
//   carries `discovery_tool: 'ts-attestor-balance-delta'`.
// - session_id / target_id / asset_id come from the record
//   itself, else from `defaults` (the CLI --session-id /
//   --target-id / --asset-id options); a record missing an id
//   after defaults is counted in `skipped`, never invented.
//
// Node stdlib only. Synchronous, deterministic, no I/O.
'use strict';

const crypto = require('node:crypto');
const { normalizeRawFinding } = require('./normalized-record');
const { parseTsFunctionSpans, scanTsLine } = require('./ts-enclosing-function');
const { checkTsLanguageGate } = require('./ts-language-gate');

const MAX_CONTENT_CHARS = 1_000_000;
const MAX_FINDINGS_PER_RECORD = 100;

// A name holding `orderId` (case-insensitive): the
// collection that gathers the order-id tokens.
const ORDER_ID_NAME = /order.?id/i;

// A hex-64 order-id regex literal, as written in the file:
// `/0x[0-9a-fA-F]{64}/` with any flags, or the same shape
// inside a longer literal.
const HEX64_LITERAL = /\/[^/\n]*0x\[0-9a-fA-F\]\{64\}[^/\n]*\/[a-z]*/;

// A named constant defined as a hex-64 regex literal:
// `const ORDER_ID_SCAN_REGEX = /0x[0-9a-fA-F]{64}/g;`
const HEX64_CONST_DEF = /(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\/[^/\n]*0x\[0-9a-fA-F\]\{64\}[^/\n]*\/[a-z]*\s*;/;

// A warn call: logger.warn / console.warn / log.warn
// (also `this.logger.warn`, which holds `logger.warn`).
const WARN_CALL = /\b(?:logger|console|log)\s*\.\s*warn\s*\(/;

// A rejection inside a branch or between the warn branch and
// the delta return: a throw, or an externalError call (the
// file's throw helper).
const REJECT = /\bthrow\b|externalError\s*\(/;

// A per-order split of the delta: division by a count / size
// / length, or an explicit per-order / split / share word.
const SPLIT = /\/\s*[^;\n]*\b(?:size|count|length)\b|\bperOrder\b|\bsplit\b/i;

// A zero literal return: `return 0;`, `return 0n;`,
// `return BigInt(0);` — a safe no-payment return, not a
// rejection of the multi-order transaction. Any other return
// between the warn branch and the delta return ends the
// chain.
const ZERO_RETURN = /^\s*return\s+(?:0n?|BigInt\s*\(\s*0\s*\))\s*;?\s*$/;

// A balance / amount identifier holding `post` or `pre`.
function deltaOperand(identifier, side) {
  if (typeof identifier !== 'string') return false;
  const lower = identifier.toLowerCase();
  return lower.includes(side) && (lower.includes('balance') || lower.includes('amount'));
}

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim() !== '';
}

function findingIdFor(functionName, collectionLine, warnLine, returnLine) {
  const digest = crypto
    .createHash('sha256')
    .update(`ts-attestor-balance-delta:${functionName}:${collectionLine}:${warnLine}:${returnLine}`, 'utf8')
    .digest('hex');
  return `ts-attestor-balance-delta-${digest.slice(0, 16)}`;
}

// The blanked-code lines of a record, computed once: the
// blanker removes strings, templates, regex literals, and
// comments, so every pattern below matches code only.
function blankedCodeLines(content) {
  const lines = content.split('\n');
  const state = { stack: [] };
  return lines.map((line) => scanTsLine(line, state).code);
}

// The names of constants defined in the file as hex-64
// regex literals (`const X = /0x[0-9a-fA-F]{64}/g;`).
// Raw lines: the blanker removes regex literals, so the
// definition is only visible before blanking.
function hex64ConstNames(rawLines) {
  const names = new Set();
  for (const line of rawLines) {
    const match = HEX64_CONST_DEF.exec(line);
    if (match !== null) names.add(match[1]);
  }
  return names;
}

// The body span of a `for` loop starting at a 1-based line:
// { start, end } over the blanked code lines, or null when
// the loop has no brace body. Brace counting is plain on
// blanked lines (strings, comments, and regex literals are
// already blank).
function forLoopSpan(codeLines, startLine) {
  const start = startLine - 1;
  let depth = 0;
  let opened = false;
  for (let line = start; line < codeLines.length; line += 1) {
    const text = codeLines[line];
    for (let col = 0; col < text.length; col += 1) {
      if (text[col] === '{') {
        depth += 1;
        opened = true;
      } else if (text[col] === '}') {
        depth -= 1;
        if (opened && depth === 0) return { start: startLine, end: line + 1 };
      }
    }
    if (!opened && line > start + 20) return null;
  }
  return null;
}

// The body span of an `if` branch starting at a 1-based
// line: { start, end } over the blanked code lines, or null
// when the branch has no brace body (a braceless branch is
// the single next non-empty line).
function ifBranchSpan(codeLines, startLine) {
  const start = startLine - 1;
  let depth = 0;
  let opened = false;
  for (let line = start; line < codeLines.length; line += 1) {
    const text = codeLines[line];
    for (let col = 0; col < text.length; col += 1) {
      if (text[col] === '{') {
        depth += 1;
        opened = true;
      } else if (text[col] === '}') {
        depth -= 1;
        if (opened && depth === 0) return { start: startLine, end: line + 1 };
      }
    }
    if (!opened) {
      // No brace on the `if` line itself: a braceless branch
      // is the next non-empty line.
      if (line === start) continue;
      if (text.trim() !== '') return { start: startLine, end: line + 1 };
      if (line > start + 5) return null;
    }
  }
  return null;
}

// The `return` statements starting on or after a 1-based
// line inside a function span, each as { text, line } where
// text runs from the `return` keyword to its `;` (a
// statement may continue onto following lines when the
// expression ends in an operator). A `return` inside a
// nested function span is not the outer function's return
// and is skipped. Statements are read off blanked-code
// lines, so a `return` inside a string or comment never
// appears.
function returnStatements(codeLines, fromLine, toLine, nestedSpans) {
  const statements = [];
  function inNested(lineNo) {
    for (const span of nestedSpans) {
      if (lineNo >= span.start && lineNo <= span.end) return true;
    }
    return false;
  }
  for (let index = fromLine - 1; index <= toLine - 1; index += 1) {
    if (inNested(index + 1)) continue;
    const text = codeLines[index];
    let searchFrom = 0;
    for (;;) {
      const at = text.indexOf('return', searchFrom);
      if (at < 0) break;
      const before = at === 0 ? '' : text[at - 1];
      const after = text[at + 6] || '';
      if ((before === '' || !/[A-Za-z0-9_$]/.test(before))
        && (after === '' || !/[A-Za-z0-9_$]/.test(after))) {
        let statement = text.slice(at);
        let lineNo = index + 1;
        let consumed = index;
        while (!statement.includes(';') && consumed + 1 <= toLine - 1 && consumed - index < 5) {
          consumed += 1;
          if (inNested(consumed + 1)) break;
          statement += ` ${codeLines[consumed].trim()}`;
          lineNo = consumed + 1;
        }
        // The statement ends at its `;`: trailing code on
        // the same line (`{ return 0n; }`) is not part of it.
        const semi = statement.indexOf(';');
        if (semi >= 0) statement = statement.slice(0, semi + 1);
        statements.push({ text: statement.trim(), line: index + 1, endLine: lineNo });
      }
      searchFrom = at + 6;
    }
  }
  return statements;
}

// Scan one function span for the three-part shape. Returns
// the finding parts, or null when the shape is absent.
// `codeLines` are the blanked-code lines of the whole
// record, `rawLines` the unblanked lines (regex literals
// are only visible there); `span` is { name, start, end }
// (1-based lines); `allSpans` are every span in the record,
// for skipping returns inside nested functions.
function scanFunction(codeLines, rawLines, span, allSpans, hex64Names) {
  const start = span.start - 1;
  const end = span.end - 1;

  // (a) The order-id collection: a Set / array fill into a
  // name holding `orderId`. The fill line is the `.add(` /
  // `.push(` call; the collection name is its receiver.
  let collection = null;
  let collectionLine = 0;
  for (let index = start; index <= end; index += 1) {
    const fill = /\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*(?:add|push)\s*\(/.exec(codeLines[index]);
    if (fill !== null && ORDER_ID_NAME.test(fill[1])) {
      collection = fill[1];
      collectionLine = index + 1;
      break;
    }
  }
  if (collection === null) return null;

  // (a) The fill source: a `matchAll` over a hex-64 regex
  // (a literal, or a named constant defined as one), or a
  // loop scan over memo / instruction data whose body holds
  // the fill.
  let scanLine = 0;
  let hasMatchAll = false;
  for (let index = start; index <= end; index += 1) {
    const call = /\.matchAll\s*\(\s*([^)]*)\)/.exec(codeLines[index]);
    if (call === null) continue;
    const arg = call[1].trim();
    // The literal is blanked in code lines, so it is checked
    // on the raw line.
    if (HEX64_LITERAL.test(rawLines[index])) {
      hasMatchAll = true;
      scanLine = index + 1;
      break;
    }
    if (hex64Names.has(arg)) {
      hasMatchAll = true;
      scanLine = index + 1;
      break;
    }
  }
  let hasMemoLoop = false;
  if (!hasMatchAll) {
    for (let index = start; index <= end; index += 1) {
      if (!/^\s*for\s*\(/.test(codeLines[index])) continue;
      const loop = forLoopSpan(codeLines, index + 1);
      if (loop === null) continue;
      if (collectionLine < loop.start || collectionLine > loop.end) continue;
      const loopText = codeLines.slice(loop.start - 1, loop.end).join('\n');
      if (/memo|instruction|ixData|\bdata\b/i.test(loopText)) {
        hasMemoLoop = true;
        break;
      }
    }
  }
  if (!hasMatchAll && !hasMemoLoop) return null;

  // (b) The warn-only multi-order branch: `if (<collection>
  // .size > 1)` (or `.length > 1`, or `>= 2`) whose branch
  // holds a warn call and no rejection.
  const multiOrder = new RegExp(`\\bif\\s*\\(\\s*${collection.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*\\.\\s*(?:size|length)\\s*(?:>\\s*1|>=\\s*2)\\s*\\)`);
  let warnLine = 0;
  let warnEnd = 0;
  let warnMatch = '';
  for (let index = start; index <= end; index += 1) {
    const found = multiOrder.exec(codeLines[index]);
    if (found === null) continue;
    const branch = ifBranchSpan(codeLines, index + 1);
    if (branch === null) continue;
    const branchText = codeLines.slice(branch.start - 1, branch.end).join('\n');
    if (!WARN_CALL.test(branchText)) continue;
    if (REJECT.test(branchText)) continue;
    if (/\breturn\b/.test(branchText)) continue;
    warnLine = index + 1;
    warnEnd = branch.end;
    warnMatch = found[0].trim();
    break;
  }
  if (warnLine === 0) return null;

  // (c) The full balance-delta return after the warn branch:
  // `return BigInt(post...) - BigInt(pre...)` or
  // `return postAmount - preAmount`. The subtraction must be
  // the whole returned expression: a division after it is a
  // split, not a full credit. Between the warn branch and
  // the return, no rejection, no non-zero return, and no
  // split may appear; lines after the delta return do not
  // count (the SPL branch's own return sits after the SOL
  // branch's in the pinned file).
  const nestedSpans = allSpans.filter((other) => other !== span
    && other.start >= span.start && other.end <= span.end);
  const statements = returnStatements(codeLines, warnEnd + 1, span.end, nestedSpans);
  let deltaStatement = null;
  for (const statement of statements) {
    const big = /^return\s+BigInt\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)\s*-\s*BigInt\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\)\s*;?\s*$/.exec(statement.text);
    if (big !== null && deltaOperand(big[1], 'post') && deltaOperand(big[2], 'pre')) {
      deltaStatement = { ...statement, match: `return BigInt(${big[1]}) - BigInt(${big[2]})` };
      break;
    }
    const plain = /^return\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*-\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*;?\s*$/.exec(statement.text);
    if (plain !== null && deltaOperand(plain[1], 'post') && deltaOperand(plain[2], 'pre')) {
      deltaStatement = { ...statement, match: `return ${plain[1]} - ${plain[2]}` };
      break;
    }
    // Any other return before the delta return ends the
    // chain, unless it returns a zero literal or nothing (a
    // safe no-payment exit).
    if (!ZERO_RETURN.test(statement.text) && !/^return\s*;?\s*$/.test(statement.text)) {
      return null;
    }
  }
  if (deltaStatement === null) return null;
  // No rejection and no split on the lines from the warn
  // branch up to the delta return (on the return line
  // itself, only the text before the `return` keyword).
  for (let index = warnEnd; index < deltaStatement.line; index += 1) {
    const lineNo = index + 1;
    if (nestedSpans.some((other) => lineNo >= other.start && lineNo <= other.end)) continue;
    if (REJECT.test(codeLines[index]) || SPLIT.test(codeLines[index])) return null;
  }
  const returnLineText = codeLines[deltaStatement.line - 1];
  const returnAt = returnLineText.indexOf('return');
  if (returnAt > 0
    && (REJECT.test(returnLineText.slice(0, returnAt)) || SPLIT.test(returnLineText.slice(0, returnAt)))) {
    return null;
  }

  return {
    functionName: span.name,
    collection,
    collectionLine,
    scanLine,
    warnLine,
    warnMatch,
    returnLine: deltaStatement.line,
    returnMatch: deltaStatement.match,
  };
}

// Scan one content record into raw findings. Throws on a
// record that cannot be scanned (no usable content, oversized
// content, wrong-typed `source`); the caller counts those in
// `skipped`. Returns { rawFindings, truncated } where
// `truncated` is the count of matches dropped by the
// per-record cap (0 when none).
function scanRecord(record, tool) {
  if (!isNonEmptyString(record.content)) {
    throw new Error('ts-attestor-balance-delta: record has no non-empty string "content" to scan.');
  }
  if (record.content.length > MAX_CONTENT_CHARS) {
    throw new Error(`ts-attestor-balance-delta: content exceeds the ${MAX_CONTENT_CHARS} character limit.`);
  }
  if (record.source !== undefined && record.source !== null && !isNonEmptyString(record.source)) {
    throw new Error('ts-attestor-balance-delta: "source" must be a non-empty string when present.');
  }
  checkTsLanguageGate(record, 'ts-attestor-balance-delta');
  const source = isNonEmptyString(record.source) ? record.source : null;

  const rawLines = record.content.split('\n');
  const codeLines = blankedCodeLines(record.content);
  const hex64Names = hex64ConstNames(rawLines);
  const functionSpans = parseTsFunctionSpans(record.content);
  const rawFindings = [];
  let truncated = 0;

  for (const span of functionSpans) {
    const found = scanFunction(codeLines, rawLines, span, functionSpans, hex64Names);
    if (found === null) continue;
    if (rawFindings.length >= MAX_FINDINGS_PER_RECORD) {
      truncated += 1;
      continue;
    }
    const where = source
      ? `source "${source}", collection line ${found.collectionLine}, warn line ${found.warnLine}, return line ${found.returnLine}`
      : `collection line ${found.collectionLine}, warn line ${found.warnLine}, return line ${found.returnLine}`;
    rawFindings.push({
      finding_id: findingIdFor(found.functionName, found.collectionLine, found.warnLine, found.returnLine),
      title: `Attestor balance-delta in function \`${found.functionName}\``,
      vulnerability_type: 'business logic flaw',
      description: `Function \`${found.functionName}\` collects order-id tokens into \`${found.collection}\` (line ${found.collectionLine}), warns when more than one order id is present (line ${found.warnLine}), then returns the recipient's full balance delta (line ${found.returnLine}) with no split of the delta across the orders and no rejection of the transaction. One payment can therefore be credited once per order it names. The detector scans only the text it is handed and never executes it; whether the named orders are all live claims is unproven — verify out of band before reporting.`,
      impact: 'A single payment can be claimed once for each order id named in the same transaction, crediting the same funds several times over.',
      remediation: 'Reject the transaction when more than one order id is referenced, or split the balance delta across the referenced orders and credit each order only its own share.',
      severity: 'high',
      cwe_id: 'CWE-841',
      steps_to_reproduce: [
        'Run `sentinel detect --detector ts-attestor-balance-delta --input <record.json>` over the record carrying the text.',
        `Observe the finding for function \`${found.functionName}\` at ${where}.`,
        'Verify out of band whether the named orders are live claims and whether the delta is paid out before reporting — the detector never executes the code, so exploitability is unproven.',
      ],
      proof_of_concept: `Matched attestor-balance-delta in function \`${found.functionName}\` at ${where}: ${found.warnMatch}; ${found.returnMatch}`,
      evidence: [
        {
          type: 'pattern-match',
          pattern: 'attestor-balance-delta',
          function: found.functionName,
          enclosing_function: found.functionName,
          line: found.warnLine,
          column: codeLines[found.warnLine - 1].indexOf('if') + 1,
          match: found.warnMatch,
          collection: found.collection,
          collectionLine: found.collectionLine,
          ...(found.scanLine > 0 ? { scanLine: found.scanLine } : {}),
          warnLine: found.warnLine,
          returnLine: found.returnLine,
          returnMatch: found.returnMatch,
          notes: `Legitimate flow: a fill transaction names exactly one order id, and the returned delta is that order's payment. Abused flow: the same transaction names a second order id, the branch only warns, and the full delta is returned, so the same payment is credited once per named order.`,
          ...(source ? { source } : {}),
        },
      ],
      discovery_tool: tool || 'ts-attestor-balance-delta',
      ...(isNonEmptyString(record.session_id) ? { session_id: record.session_id } : {}),
      ...(isNonEmptyString(record.target_id) ? { target_id: record.target_id } : {}),
      ...(isNonEmptyString(record.asset_id) ? { asset_id: record.asset_id } : {}),
    });
  }

  return { rawFindings, truncated };
}

// The detector: tsAttestorBalanceDeltaDetector(input, defaults)
// -> { findings, skipped, errors }. A batch record
// `{ tool, results: [...] }` scans each result with the batch
// tool forced as discovery_tool (the stub convention); any
// other object is treated as a single content record. A
// non-object input throws DETECTOR_INVALID_INPUT. Bad records
// are counted in `skipped`, never thrown.
function tsAttestorBalanceDeltaDetector(input, defaults) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('DETECTOR_INVALID_INPUT: detector input must be an object (a content record or a { tool, results } batch).');
  }
  let records;
  let tool;
  if (Array.isArray(input.results)) {
    if (input.tool !== undefined && input.tool !== null && !isNonEmptyString(input.tool)) {
      throw new Error('DETECTOR_INVALID_INPUT: batch tool must be a non-empty string when present.');
    }
    records = input.results;
    tool = isNonEmptyString(input.tool) ? input.tool : undefined;
  } else {
    records = [input];
    tool = undefined;
  }

  const findings = [];
  const errors = [];
  let skipped = 0;
  for (const record of records) {
    try {
      if (!record || typeof record !== 'object' || Array.isArray(record)) {
        throw new Error('ts-attestor-balance-delta: each record must be an object with a "content" string.');
      }
      const { rawFindings, truncated } = scanRecord(record, tool);
      for (const raw of rawFindings) {
        findings.push(normalizeRawFinding(raw, defaults));
      }
      if (truncated > 0) {
        errors.push(`ts-attestor-balance-delta: ${truncated} additional match${truncated === 1 ? '' : 'es'} truncated in this record (first ${MAX_FINDINGS_PER_RECORD} reported).`);
      }
    } catch (error) {
      skipped += 1;
      errors.push(error instanceof Error ? error.message : String(error));
    }
  }
  return { findings, skipped, errors };
}

module.exports = tsAttestorBalanceDeltaDetector;
module.exports.tsAttestorBalanceDeltaDetector = tsAttestorBalanceDeltaDetector;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = findingIdFor;
