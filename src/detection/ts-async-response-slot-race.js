// Second TypeScript detector (round 320):
// ts-async-response-slot-race.
//
// A single-slot promise bridge that rejects the previous
// request and overwrites the slot BEFORE the new request is
// displayed, then resolves whatever promise currently sits
// in the slot when the user approves the displayed request,
// delivers the displayed request's signed response to the
// second requester and tells the first requester it was
// cancelled. The shape is pinned by the Keeper TON Connect
// routing analysis (round 319, docs/
// keeper-tonconnect-routing-r319.md): the injected-request
// handler rejects the previous promise and overwrites
// `injectedBridgeResponseRef.current` synchronously before
// calling `onTransaction`
// (TonConnectSubscription.tsx:38-56); `onTransaction`
// throws "Request already in progress" when a prompt is
// displayed and the call is unawaited, so the first prompt
// stays displayed (:91-102); approval resolves whatever
// promise is in the slot now, with a response whose id is
// the displayed request's id (:150-161); the bridge
// resolves by queryId only, with no response-id check
// (native-bridge.ts:21-30).
//
// The detector is a regex scan of operator-supplied local
// text, in the same shape as ts-attestor-balance-delta
// (round 165): it scans the `content` string of a local
// input record handed to
// `sentinel detect --detector ts-async-response-slot-race
// --input <record.json>`. It never reads a file itself,
// never makes a request, and never executes the code it
// scans: a match proves the four-part shape is present in
// the supplied text; it does not prove two requesters can
// actually be live at once, that a second request can land
// while a prompt is displayed, or that the receiving side
// skips its own id check. Every finding therefore carries
// the default confidence `potential`, and exploitability
// must be verified out of band before reporting. There is
// no JS parse path: the file is TypeScript and the
// JavaScript parser rejects `import type`, so a parse step
// would add nothing — parse success alone is not a catch
// (G-16).
//
// THE SHAPE (all four parts in ONE file, tied to the SAME
// slot; the slot is a React-ref-style `<name>.current` or a
// class field `this.<name>`; since round 345 the parts may
// use equivalent renamed bases — direct rename chains and
// the hook-return rename `const x = useHook()` where the
// hook returns its `ref`, the alias shape that made the
// detector miss the real Keeper source in round 338 — see
// equivalentSlots below):
//   (a) a slot overwrite with promise callbacks:
//       `<slot> = { ... resolve ... reject ... }` — the
//       object literal carries both a `resolve` and a
//       `reject` entry (shorthand or `key: value`);
//   (b) a rejection of the PREVIOUS occupant of the same
//       slot before the overwrite, in the same enclosing
//       function: `<slot>?.reject(` / `<slot>.reject(`, or
//       through a local alias (`const prev = <slot>;`
//       then `prev?.reject(`);
//   (c) dispatch evidence that the displayed request can
//       lag the slot: either an unawaited handler call
//       after the overwrite in the same function (a bare
//       `onTransaction(...);` / `void onTransaction(...);`
//       statement — no `await`, no `return`, no chained
//       `.catch(`), or an "already in progress" throw
//       anywhere in the file (the guard that keeps the
//       first prompt displayed while the slot moves on);
//   (d) a resolve of the CURRENT slot occupant from a
//       DIFFERENT function, with a response-shaped
//       argument (it mentions `.id`, `response`, `result`,
//       `boc`, `signature`, or `signed`) and no request-id
//       equality check in that function before the resolve
//       and no keyed `.get(...id...)` lookup: the approval
//       path resolves whoever is in the slot now.
// One finding per slot per record; the evidence pins the
// reject line, the overwrite line, the dispatch/guard
// line, and the resolve line, and the description names
// both functions.
//
// DELIBERATE SCOPE NARROWING (read this first): each part
// alone is NOT flagged, and the safe shapes stay silent:
//   - a queue / serialization: an awaited mutex/lock, a
//     queue shift/acquire, or an await of the previous /
//     pending request before the overwrite suppresses the
//     finding — requests are processed one at a time, so
//     the slot never moves under a displayed prompt;
//   - resolve by request id: an `.id` equality comparison
//     or a keyed `.get(...id...)` lookup in the resolving
//     function before the resolve suppresses the finding —
//     the response can only reach the matching requester
//     (a `Map` keyed by request id never matches part (a)
//     at all: there is no single slot to overwrite);
//   - reject the NEW request while busy: an
//     `if (<slot>) { ... return/throw }` guard before the
//     overwrite suppresses the finding, and the plain form
//     (rejecting the new request's own `reject` parameter
//     without touching the slot) never matches part (b);
//   - a single normal request: slot assignment plus a
//     current-slot resolve with no previous-occupant
//     rejection is ordinary promise bridging and stays
//     silent.
// The detector cannot know whether two requesters can be
// live at once, whether the platform suspends background
// requesters, or whether a receiver outside the file
// checks the response id — all three need review out of
// band. Known misses, by construction: a plain-variable
// slot (`pending = { resolve, reject }` with no `.current`
// / `this.`), a destructured resolve
// (`const { resolve } = <slot> ?? {}; resolve(...)`), an
// object-return rename destructured by the caller
// (`return { responseRef: ref }` +
// `const { responseRef: x } = useHook()`), a rename
// through a function argument, a
// resolve argument with no response-shaped name, an
// awaited dispatch with no rollback and no
// "already in progress" guard text, and a handler split
// across files (the four parts must share one record).
//
// LANGUAGE GATE (round 165, G-14): the record is refused
// (skipped, reason `language-mismatch`) when its `language`
// is set and not TypeScript / JavaScript, or its `filename`
// does not end in `.ts` / `.tsx` / `.js` / `.mjs` / `.cjs` /
// `.jsx` — see ts-language-gate.js. A record carrying
// neither signal scans as written.
//
// Safety properties (tested, not assumed):
// - A finding carries only constructed match fragments
//   (`<slot>?.reject(`, `<slot> = { resolve, reject }`,
//   the dispatch callee, `<slot>?.resolve(`), never whole
//   source lines: a line could hold adjacent sensitive
//   data, and the fragment itself is the evidence.
// - `finding_id` is deterministic:
//   `ts-async-response-slot-race-` + the first 16 hex
//   chars of SHA-256
//   (`ts-async-response-slot-race:<slot>:<rejectLine>:
//   <overwriteLine>:<resolveLine>`).
// - Each finding carries both enclosing function names:
//   the evidence entry holds `enclosing_function` (the
//   overwriting handler) and `resolve_function`, so a
//   finding can be triaged by name without opening the
//   file.
// - One finding per slot per record; at most
//   MAX_FINDINGS_PER_RECORD (100) findings per record;
//   further matches are dropped and the drop is recorded
//   in `errors` so a truncated scan is visible, never
//   silent.
// - Content over MAX_CONTENT_CHARS (1,000,000) is skipped,
//   not scanned; the CLI already bounds the input file to
//   10 MiB, this bound keeps the scan itself bounded.
// - A record without a non-empty string `content` is
//   counted in `skipped` with its error recorded, never
//   thrown; a bad record never aborts a batch. A
//   non-object input throws DETECTOR_INVALID_INPUT,
//   exactly like the stub detector.
// - Batch records `{ tool, results: [...] }` follow the
//   stub convention: the batch `tool`, when present, is
//   forced as `discovery_tool` on every finding; otherwise
//   the finding carries
//   `discovery_tool: 'ts-async-response-slot-race'`.
// - session_id / target_id / asset_id come from the record
//   itself, else from `defaults` (the CLI --session-id /
//   --target-id / --asset-id options); a record missing an
//   id after defaults is counted in `skipped`, never
//   invented.
//
// Node stdlib only. Synchronous, deterministic, no I/O.
'use strict';

const crypto = require('node:crypto');
const { normalizeRawFinding } = require('./normalized-record');
const { parseTsFunctionSpans, scanTsLine } = require('./ts-enclosing-function');
const { checkTsLanguageGate } = require('./ts-language-gate');

const MAX_CONTENT_CHARS = 1_000_000;
const MAX_FINDINGS_PER_RECORD = 100;

// A slot assignment opening an object literal:
// `injectedBridgeResponseRef.current = {` or
// `this.pendingResponse = {`. The `(?!=)` keeps `==` /
// `===` comparisons out.
const SLOT_ASSIGN = /([A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*\s*\.\s*current|this\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)\s*=(?!=)\s*\{/g;

// An unawaited dispatch callee: the handler / prompt /
// request verbs a bridge uses to display the new request.
// A bare logging or bookkeeping call after the overwrite
// is not dispatch evidence.
const DISPATCH_CALLEE = /^(?:on[A-Z]|set(?:[A-Z][A-Za-z0-9_$]*)?(?:Request|Prompt|Modal|Transaction|Approval)|handle[A-Z]|dispatch[A-Z]?|show[A-Z]|present[A-Z]|open[A-Z][A-Za-z0-9_$]*(?:Prompt|Modal|Request)|process[A-Z]|start[A-Z])/;

// A response-shaped resolve argument: it names the
// displayed request's id or the signed payload. A plain
// `resolve(value)` is not evidence the displayed response
// is being delivered to the slot occupant.
const RESPONSE_ARG = /\.id\b|\bresponse\b|\bresult\b|\bboc\b|\bsignature\b|\bsigned\b/i;

// Serialization before the overwrite: an awaited
// mutex/lock/queue/previous/pending, or a queue
// shift/acquire/runExclusive. Requests processed one at a
// time never move the slot under a displayed prompt.
const SERIALIZED = /\bawait\b[^;\n]*\b(?:mutex|lock|queue|previous|pending|inFlight|current)\b|\b(?:mutex|queue|lock)\s*\.\s*(?:acquire|shift|runExclusive|dequeue)\s*\(|\bawait\s+[A-Za-z_$][A-Za-z0-9_$]*\s*\.\s*(?:acquire|runExclusive)\s*\(/i;

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim() !== '';
}

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// A slot as a regex fragment tolerating spacing around
// dots: `a.b.current` -> `a\\s*\\.\\s*b\\s*\\.\\s*current`.
function slotPatternFor(slot) {
  return slot.split('.').map(escapeRegExp).join('\\s*\\.\\s*');
}

function findingIdFor(slot, rejectLine, overwriteLine, resolveLine) {
  const digest = crypto
    .createHash('sha256')
    .update(`ts-async-response-slot-race:${slot}:${rejectLine}:${overwriteLine}:${resolveLine}`, 'utf8')
    .digest('hex');
  return `ts-async-response-slot-race-${digest.slice(0, 16)}`;
}

// The blanked-code lines of a record, computed once: the
// blanker removes strings, templates, regex literals, and
// comments, so every pattern below matches code only. The
// one raw-text check ("already in progress") runs on the
// raw lines, because the guard text lives in a string.
function blankedCodeLines(content) {
  const lines = content.split('\n');
  const state = { stack: [] };
  return lines.map((line) => scanTsLine(line, state).code);
}

// The innermost function span covering a 1-based line, or
// null when the line sits outside every span.
function innermostSpan(spans, lineNo) {
  let best = null;
  for (const span of spans) {
    if (lineNo < span.start || lineNo > span.end) continue;
    if (best === null || span.start > best.start
      || (span.start === best.start && span.end < best.end)) {
      best = span;
    }
  }
  return best;
}

// Equivalent slot expressions under ref-object renaming
// (round 345). Round 338 found the detector MISSING the
// real Keeper source: the hook writes `ref.current`,
// returns the ref, and the caller renames it
// (`const injectedBridgeResponseRef =
// useInjectedBridgeRequestsSubscription(...)`), so the
// approval path resolves
// `injectedBridgeResponseRef.current` — the same slot
// under a second name, split across the hook return
// boundary. Canonicalization joins base names (the part
// before `.current`) into one group, to a fixpoint, via:
//   - direct rename: `const x = ref;` / `x = ref;`
//     (chains included, either direction);
//   - hook return, forward: a function whose span
//     contains the overwrite returns a group member
//     (`return ref;`) and a caller binds the call
//     (`const x = useHook(...);`) — x joins. The span
//     constraint keeps two hooks that each return their
//     own local `ref` from being merged: only the hook
//     that contains THIS overwrite contributes;
//   - hook return, reverse: the caller binds a group
//     member (`const injectedBridgeResponseRef =
//     useHook(...);`) and the hook returns `ref` whose
//     `.current` is used inside the hook — `ref` joins,
//     so an overwrite under the caller name still ties
//     to a resolve under the hook name.
// Not modeled: an object return destructured by the
// caller (`return { responseRef: ref }` +
// `const { responseRef: x } = useHook()`), a rename
// through a function argument, and a `this.<name>` slot
// (no base to rename). Searched over the whole record;
// a base name shadowed by an unrelated local of the same
// name is a documented blind spot of the regex layer,
// narrowed by the span constraints above.
const RENAME_EDGE = /(?:^\s*|[;{]\s*)(?:(?:const|let|var)\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=;]+)?=(?!=)\s*([A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)*)\s*(?:;|,|\)|$)/;
const HOOK_CALL_BIND = /(?:^\s*|[;{]\s*)(?:(?:const|let|var)\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=;]+)?=(?!=)\s*(?:await\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/;
const BARE_RETURN = /^\s*return\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*;/;
const NON_ALIAS_RHS = new Set(['null', 'undefined', 'true', 'false', 'this']);

function equivalentSlots(codeLines, spans, slot, overwriteLine) {
  if (!slot.endsWith('.current')) return [slot];
  const base = slot.slice(0, -'.current'.length);
  const group = new Set([base]);

  const renameEdges = [];
  const callBinds = [];
  for (const line of codeLines) {
    const rename = RENAME_EDGE.exec(line);
    if (rename !== null) {
      const rhs = rename[2].replace(/\s+/g, '');
      if (!NON_ALIAS_RHS.has(rhs) && !rhs.endsWith('.current') && rename[1] !== rhs) {
        renameEdges.push([rename[1], rhs]);
      }
    }
    const bind = HOOK_CALL_BIND.exec(line);
    if (bind !== null) callBinds.push([bind[1], bind[2]]);
  }

  // Bare returns attributed to their innermost span, so a
  // nested callback's return never counts as the hook's.
  const spanReturns = spans.map((span) => {
    const returned = new Set();
    for (let lineNo = span.start; lineNo <= span.end && lineNo <= codeLines.length; lineNo += 1) {
      const match = BARE_RETURN.exec(codeLines[lineNo - 1]);
      if (match === null) continue;
      const inner = innermostSpan(spans, lineNo);
      if (inner !== null && inner.start === span.start && inner.end === span.end) {
        returned.add(match[1]);
      }
    }
    return { span, returned };
  });

  let changed = true;
  while (changed && group.size <= 16) {
    changed = false;
    const join = (name) => {
      if (!group.has(name)) {
        group.add(name);
        changed = true;
      }
    };
    for (const [lhs, rhs] of renameEdges) {
      if (group.has(rhs)) join(lhs);
      if (group.has(lhs)) join(rhs);
    }
    for (const [bound, callee] of callBinds) {
      for (const { span, returned } of spanReturns) {
        if (span.name !== callee || returned.size === 0) continue;
        const spanHasOverwrite = overwriteLine >= span.start && overwriteLine <= span.end;
        for (const name of returned) {
          if (spanHasOverwrite && group.has(name)) join(bound);
          if (group.has(bound) && !group.has(name)) {
            const usage = new RegExp(`\\b${escapeRegExp(name)}\\s*\\.\\s*current\\b`);
            const spanText = codeLines.slice(span.start - 1, span.end).join('\n');
            if (usage.test(spanText)) join(name);
          }
        }
      }
    }
  }
  return [slot, ...[...group].filter((name) => name !== base).map((name) => `${name}.current`)];
}

// Local aliases of a slot's current value:
// `const prev = <slot>;` yields `prev`, so a later
// `prev?.reject(` / `prev?.resolve(` still ties to the
// slot. Searched over the whole record; an alias name
// reused for another slot is a documented blind spot of
// the regex layer.
function slotAliases(codeLines, slot) {
  const names = new Set();
  const pattern = new RegExp(`\\b(?:const|let|var)\\s+([A-Za-z_$][A-Za-z0-9_$]*)\\s*=\\s*${slotPatternFor(slot)}\\b`);
  for (const line of codeLines) {
    const match = pattern.exec(line);
    if (match !== null) names.add(match[1]);
  }
  return names;
}

// The first line in [fromLine, toLine] (1-based, inclusive)
// matching `pattern`, or 0.
function firstMatchLine(codeLines, fromLine, toLine, pattern) {
  for (let lineNo = fromLine; lineNo <= toLine && lineNo <= codeLines.length; lineNo += 1) {
    if (pattern.test(codeLines[lineNo - 1])) return lineNo;
  }
  return 0;
}

// Does the object literal opened at the assignment carry
// both a `resolve` and a `reject` entry? The window runs
// from the assignment line to the literal's closing line
// (a line that is only `}` / `};` / `})`), at most 12
// lines — a promise-callback slot is a small object.
function objectCarriesCallbacks(codeLines, assignLine) {
  let text = '';
  for (let lineNo = assignLine; lineNo <= Math.min(assignLine + 11, codeLines.length); lineNo += 1) {
    text += `${codeLines[lineNo - 1]}\n`;
    if (lineNo > assignLine && /^\s*\}\s*\)?\s*;?\s*$/.test(codeLines[lineNo - 1])) break;
  }
  return /\bresolve\b/.test(text) && /\breject\b/.test(text);
}

// The argument text of a call whose `(` sits at
// (lineNo, col) over the blanked code lines, balanced
// across lines, or '' when unbalanced. Parentheses inside
// strings/comments are already blanked.
function callArgument(codeLines, lineNo, col) {
  let depth = 0;
  let text = '';
  for (let line = lineNo - 1; line < codeLines.length && line < lineNo + 10; line += 1) {
    const row = codeLines[line];
    const from = line === lineNo - 1 ? col : 0;
    for (let index = from; index < row.length; index += 1) {
      const ch = row[index];
      if (ch === '(') {
        depth += 1;
        if (depth === 1) continue;
      } else if (ch === ')') {
        depth -= 1;
        if (depth === 0) return text;
      }
      if (depth >= 1) text += ch;
    }
    text += ' ';
  }
  return '';
}

// Scan one record for the four-part shape. Returns a list
// of finding parts, one per qualifying slot.
function scanShape(codeLines, rawLines, spans) {
  const found = [];
  const seenSlots = new Set();
  const seenGroups = new Set();

  for (let index = 0; index < codeLines.length; index += 1) {
    const lineNo = index + 1;
    SLOT_ASSIGN.lastIndex = 0;
    let assign;
    while ((assign = SLOT_ASSIGN.exec(codeLines[index])) !== null) {
      const slot = assign[1].replace(/\s+/g, '');
      if (seenSlots.has(slot)) continue;
      if (!objectCarriesCallbacks(codeLines, lineNo)) continue;

      const overwriteSpan = innermostSpan(spans, lineNo);
      const handlerStart = overwriteSpan ? overwriteSpan.start : Math.max(1, lineNo - 40);
      const handlerEnd = overwriteSpan ? overwriteSpan.end : Math.min(codeLines.length, lineNo + 40);
      // The same slot under renamed bases (round 345):
      // every part below may use any equivalent expression.
      const equivalents = equivalentSlots(codeLines, spans, slot, lineNo);
      const groupKey = [...equivalents].sort().join('|');
      if (seenGroups.has(groupKey)) continue;
      const aliases = new Set();
      for (const equivalent of equivalents) {
        for (const alias of slotAliases(codeLines, equivalent)) aliases.add(alias);
      }

      // (b) The previous occupant is rejected before the
      // overwrite, in the same function: directly on the
      // slot (any equivalent name), or through a local
      // alias of its value.
      let rejectLine = 0;
      let rejectSlot = slot;
      for (const equivalent of equivalents) {
        rejectLine = firstMatchLine(
          codeLines, handlerStart, lineNo - 1,
          new RegExp(`${slotPatternFor(equivalent)}\\s*\\??\\.\\s*reject\\s*\\(`),
        );
        if (rejectLine !== 0) {
          rejectSlot = equivalent;
          break;
        }
      }
      if (rejectLine === 0) {
        for (const alias of aliases) {
          rejectLine = firstMatchLine(
            codeLines, handlerStart, lineNo - 1,
            new RegExp(`\\b${escapeRegExp(alias)}\\s*\\??\\.\\s*reject\\s*\\(`),
          );
          if (rejectLine !== 0) {
            rejectSlot = alias;
            break;
          }
        }
      }
      if (rejectLine === 0) continue;

      const beforeText = codeLines.slice(handlerStart - 1, lineNo - 1).join('\n');

      // Safe shape: reject the NEW request while busy. An
      // `if (<slot>)` guard with a return/throw before the
      // overwrite means the overwrite only runs on an empty
      // slot; the previous occupant is never displaced.
      const busyGuards = equivalents.map((equivalent) => new RegExp(
        `\\bif\\s*\\(\\s*${slotPatternFor(equivalent)}\\s*(?:!==?\\s*(?:null|undefined)\\s*)?\\)`,
      ));
      let busyGuarded = false;
      for (let guardLine = handlerStart; guardLine < lineNo; guardLine += 1) {
        if (!busyGuards.some((busyGuard) => busyGuard.test(codeLines[guardLine - 1]))) continue;
        const branch = codeLines.slice(guardLine - 1, Math.min(guardLine + 5, lineNo - 1)).join('\n');
        if (/\b(?:return|throw)\b/.test(branch)) {
          busyGuarded = true;
          break;
        }
      }
      if (busyGuarded) continue;

      // Safe shape: queue / serialization before the
      // overwrite.
      if (SERIALIZED.test(beforeText)) continue;

      // (c) Dispatch evidence: an unawaited handler call
      // after the overwrite in the same function, or an
      // "already in progress" throw in the file.
      let dispatchLine = 0;
      let dispatchCallee = '';
      for (let callLine = lineNo + 1; callLine <= Math.min(handlerEnd, lineNo + 15); callLine += 1) {
        const row = codeLines[callLine - 1];
        const call = /^\s*(void\s+)?([A-Za-z_$][A-Za-z0-9_$]*(?:\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*)?)\s*\(/.exec(row);
        if (call === null) continue;
        const callee = call[2].replace(/\s+/g, '');
        const lastSegment = callee.split('.').pop();
        if (!DISPATCH_CALLEE.test(lastSegment)) continue;
        // A chained .catch( on the call or its continuation
        // lines is rollback evidence: not unawaited dispatch.
        const chained = codeLines.slice(callLine - 1, Math.min(callLine + 3, handlerEnd)).join('\n');
        if (/\.catch\s*\(/.test(chained)) continue;
        dispatchLine = callLine;
        dispatchCallee = callee;
        break;
      }
      let guardLine = 0;
      if (dispatchLine === 0) {
        for (let rawIndex = 0; rawIndex < rawLines.length; rawIndex += 1) {
          if (/already in progress/i.test(rawLines[rawIndex])
            && /\bthrow\b/.test(codeLines[rawIndex])) {
            guardLine = rawIndex + 1;
            break;
          }
        }
        if (guardLine === 0) continue;
      }

      // (d) The current slot occupant is resolved from a
      // different function, with a response-shaped
      // argument and no request-id check before it.
      const resolvePatterns = [
        ...equivalents.map((equivalent) => ({
          expr: equivalent,
          pattern: new RegExp(`${slotPatternFor(equivalent)}\\s*\\??\\.\\s*resolve\\s*\\(`, 'g'),
        })),
        ...[...aliases].map((alias) => ({
          expr: alias,
          pattern: new RegExp(`\\b${escapeRegExp(alias)}\\s*\\??\\.\\s*resolve\\s*\\(`, 'g'),
        })),
      ];
      let resolveHit = null;
      for (let resolveIndex = 0; resolveIndex < codeLines.length && resolveHit === null; resolveIndex += 1) {
        const resolveLine = resolveIndex + 1;
        if (resolveLine === lineNo) continue;
        for (const { expr, pattern } of resolvePatterns) {
          pattern.lastIndex = 0;
          const match = pattern.exec(codeLines[resolveIndex]);
          if (match === null) continue;
          const resolveSpan = innermostSpan(spans, resolveLine);
          // Different function: both spans known and unequal,
          // or one span known and the other line sits outside
          // it (a signature shape the span scan cannot place,
          // e.g. a function-type return annotation, still
          // proves separateness). Only when neither line has
          // a span does line distance decide.
          let sameFunction;
          if (overwriteSpan !== null && resolveSpan !== null) {
            sameFunction = overwriteSpan.start === resolveSpan.start;
          } else if (resolveSpan !== null) {
            sameFunction = lineNo >= resolveSpan.start && lineNo <= resolveSpan.end;
          } else if (overwriteSpan !== null) {
            sameFunction = resolveLine >= overwriteSpan.start && resolveLine <= overwriteSpan.end;
          } else {
            sameFunction = Math.abs(resolveLine - lineNo) <= 30;
          }
          if (sameFunction) continue;
          const openCol = codeLines[resolveIndex].indexOf('(', match.index);
          const argument = callArgument(codeLines, resolveLine, openCol);
          if (!RESPONSE_ARG.test(argument)) continue;
          // Safe shape: resolve by request id. An `.id`
          // equality comparison or a keyed `.get(...id...)`
          // lookup in the resolving function before the
          // resolve binds the response to its requester.
          const resolveStart = resolveSpan ? resolveSpan.start : Math.max(1, resolveLine - 40);
          const resolveBefore = codeLines.slice(resolveStart - 1, resolveLine - 1).join('\n');
          // Round 346: the equality must name a request /
          // response / payload identifier. An unrelated
          // `.id ===` elsewhere in a large component (the
          // real Keeper file compares `c.wallet.id ===
          // wallet.id` 69 lines above the resolve) is not
          // a request-id check and must not suppress.
          if (resolveBefore.split('\n').some((row) => (
            /\b(?:request|response|payload|pending|displayed|currentRequest)\w*\s*\.\s*id\b[^;\n]*(?:===|!==|==|!=)/i.test(row)
            || /(?:===|!==|==|!=)[^;\n]*\b(?:request|response|payload|pending|displayed|currentRequest)\w*\s*\.\s*id\b/i.test(row)
          ))) continue;
          if (/\.get\s*\([^)]*\.id\b/.test(resolveBefore)) continue;
          resolveHit = {
            line: resolveLine,
            expr,
            functionName: resolveSpan ? resolveSpan.name : '(top level)',
          };
          break;
        }
      }
      if (resolveHit === null) continue;

      seenSlots.add(slot);
      seenGroups.add(groupKey);
      found.push({
        slot,
        slotAliases: equivalents.length > 1 ? equivalents : null,
        rejectSlot,
        resolveSlot: resolveHit.expr,
        rejectLine,
        overwriteLine: lineNo,
        dispatchLine,
        dispatchCallee,
        guardLine,
        resolveLine: resolveHit.line,
        handlerName: overwriteSpan ? overwriteSpan.name : '(top level)',
        resolveFunctionName: resolveHit.functionName,
      });
    }
  }
  return found;
}

// Scan one content record into raw findings. Throws on a
// record that cannot be scanned (no usable content,
// oversized content, wrong-typed `source`); the caller
// counts those in `skipped`. Returns
// { rawFindings, truncated } where `truncated` is the
// count of matches dropped by the per-record cap.
function scanRecord(record, tool) {
  if (!isNonEmptyString(record.content)) {
    throw new Error('ts-async-response-slot-race: record has no non-empty string "content" to scan.');
  }
  if (record.content.length > MAX_CONTENT_CHARS) {
    throw new Error(`ts-async-response-slot-race: content exceeds the ${MAX_CONTENT_CHARS} character limit.`);
  }
  if (record.source !== undefined && record.source !== null && !isNonEmptyString(record.source)) {
    throw new Error('ts-async-response-slot-race: "source" must be a non-empty string when present.');
  }
  checkTsLanguageGate(record, 'ts-async-response-slot-race');
  const source = isNonEmptyString(record.source) ? record.source : null;

  const rawLines = record.content.split('\n');
  const codeLines = blankedCodeLines(record.content);
  const spans = parseTsFunctionSpans(record.content);
  const matches = scanShape(codeLines, rawLines, spans);
  const rawFindings = [];
  let truncated = 0;

  for (const match of matches) {
    if (rawFindings.length >= MAX_FINDINGS_PER_RECORD) {
      truncated += 1;
      continue;
    }
    const dispatchEvidence = match.dispatchLine !== 0
      ? `dispatches with the unawaited call \`${match.dispatchCallee}(...)\` (line ${match.dispatchLine})`
      : `guards the displayed prompt with an "already in progress" throw (line ${match.guardLine})`;
    const where = source
      ? `source "${source}", reject line ${match.rejectLine}, overwrite line ${match.overwriteLine}, resolve line ${match.resolveLine}`
      : `reject line ${match.rejectLine}, overwrite line ${match.overwriteLine}, resolve line ${match.resolveLine}`;
    const aliasNote = match.slotAliases
      ? ` The slot is renamed across the file (${match.slotAliases.map((name) => `\`${name}\``).join(' = ')}); the parts were tied by alias canonicalization (direct rename / hook return, round 345).`
      : '';
    rawFindings.push({
      finding_id: findingIdFor(match.slot, match.rejectLine, match.overwriteLine, match.resolveLine),
      title: `Async response-slot race on \`${match.slot}\` in function \`${match.handlerName}\``,
      vulnerability_type: 'business logic flaw',
      description: `Function \`${match.handlerName}\` rejects the previous occupant of the single response slot \`${match.slot}\` (line ${match.rejectLine}) and overwrites the slot with the new request's promise callbacks (line ${match.overwriteLine}), then ${dispatchEvidence}, so a second request arriving while the first prompt is displayed moves the slot without moving the prompt. Function \`${match.resolveFunctionName}\` later resolves whatever promise currently occupies the slot (line ${match.resolveLine}) with the displayed request's response and no request-id check, so the signed response is delivered to the second requester while the first is told it was cancelled.${aliasNote} The detector scans only the text it is handed and never executes it; whether two requesters can actually be live at once is unproven — verify out of band before reporting.`,
      impact: 'The displayed request\'s signed response (transaction BOC or signData signature) is delivered to a second requester/origin, while the first requester is told the request was cancelled and may retry — a double payment for one intended payment, or a signature leaked to another origin. The signed payload itself is exactly what was displayed; no unauthorized signing.',
      remediation: 'Check for an in-progress request before touching the slot: if one is displayed, reject the new request immediately and leave the slot unchanged; or key pending promises by request id and resolve only the promise matching the displayed request\'s id; or serialize requests through a queue so the slot only moves when no prompt is displayed.',
      severity: 'medium',
      cwe_id: 'CWE-362',
      steps_to_reproduce: [
        'Run `sentinel detect --detector ts-async-response-slot-race --input <record.json>` over the record carrying the text.',
        `Observe the finding for slot \`${match.slot}\` at ${where}.`,
        'Verify out of band whether a second requester can fire while the first prompt is displayed, and whether the receiving side checks the response id, before reporting — the detector never executes the code, so exploitability is unproven.',
      ],
      proof_of_concept: `Matched async-response-slot-race on \`${match.slot}\` at ${where}: ${match.rejectSlot}?.reject(; ${match.slot} = { resolve, reject }; ${match.dispatchLine !== 0 ? `${match.dispatchCallee}(...); ` : ''}${match.resolveSlot}?.resolve(response)`,
      evidence: [
        {
          type: 'pattern-match',
          pattern: 'async-response-slot-race',
          function: match.handlerName,
          enclosing_function: match.handlerName,
          resolve_function: match.resolveFunctionName,
          slot: match.slot,
          ...(match.slotAliases
            ? { slot_aliases: match.slotAliases, resolve_slot: match.resolveSlot }
            : {}),
          line: match.overwriteLine,
          column: codeLines[match.overwriteLine - 1].indexOf(match.slot.split('.')[0]) + 1,
          match: `${match.slot} = { resolve, reject }`,
          rejectLine: match.rejectLine,
          overwriteLine: match.overwriteLine,
          ...(match.dispatchLine !== 0
            ? { dispatchLine: match.dispatchLine, dispatchCallee: match.dispatchCallee }
            : { guardLine: match.guardLine }),
          resolveLine: match.resolveLine,
          notes: 'Legitimate flow: one request at a time — the slot occupant is the displayed request, approval resolves it, and the response reaches its own requester. Abused flow: a second request rejects the first promise and overwrites the slot while the first prompt stays displayed; approval resolves the second requester with the first request\'s signed response, and the first requester retries after a false cancellation.',
          ...(source ? { source } : {}),
        },
      ],
      discovery_tool: tool || 'ts-async-response-slot-race',
      ...(isNonEmptyString(record.session_id) ? { session_id: record.session_id } : {}),
      ...(isNonEmptyString(record.target_id) ? { target_id: record.target_id } : {}),
      ...(isNonEmptyString(record.asset_id) ? { asset_id: record.asset_id } : {}),
    });
  }

  return { rawFindings, truncated };
}

// The detector: tsAsyncResponseSlotRaceDetector(input,
// defaults) -> { findings, skipped, errors }. A batch
// record `{ tool, results: [...] }` scans each result
// with the batch tool forced as discovery_tool (the stub
// convention); any other object is treated as a single
// content record. A non-object input throws
// DETECTOR_INVALID_INPUT. Bad records are counted in
// `skipped`, never thrown.
function tsAsyncResponseSlotRaceDetector(input, defaults) {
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
        throw new Error('ts-async-response-slot-race: each record must be an object with a "content" string.');
      }
      const { rawFindings, truncated } = scanRecord(record, tool);
      for (const raw of rawFindings) {
        findings.push(normalizeRawFinding(raw, defaults));
      }
      if (truncated > 0) {
        errors.push(`ts-async-response-slot-race: ${truncated} additional match${truncated === 1 ? '' : 'es'} truncated in this record (first ${MAX_FINDINGS_PER_RECORD} reported).`);
      }
    } catch (error) {
      skipped += 1;
      errors.push(error instanceof Error ? error.message : String(error));
    }
  }
  return { findings, skipped, errors };
}

module.exports = tsAsyncResponseSlotRaceDetector;
module.exports.tsAsyncResponseSlotRaceDetector = tsAsyncResponseSlotRaceDetector;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = findingIdFor;
