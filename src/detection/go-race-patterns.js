// Go goroutine race detector (round 365): go-race-patterns.
// Field recall measured r370 on 4 real advisory excerpts
// (corpus/go-field): baseline 0/4, 1/4 after errgroup
// .Go(func(){}) literals + loop fan-out count as goroutine
// spans for map writes (Gotenberg); slot/chanclose/waitgroup
// had no quotable published advisory case (field-unmeasured).
// Round 431 adds two narrow shapes from the r370 misses:
// quota check-then-act TOCTOU (limit comparison released
// before the increment, no recheck under the write lock —
// goshs) and range-variable address capture escaping the
// loop without break/shadow (goxmldsig). API-contract map
// sharing without a goroutine literal (OpenTelemetry) stays
// a named out-of-shape miss: broadening every cross-method
// map write/read was rejected at r370 for FP risk.
//
// Why it exists, measured: r364 declared goroutine shared-state
// race unmeasured (no fixture, no detector). On the r365
// labeled race corpus (corpus/go-race/, 12 positive + 12
// negative synthetic fixtures, 2 per pattern) the five generic
// r337 text detectors and go-unsafe-patterns each catch 0/12
// positives. This detector is the minimal race layer the
// fixtures prove necessary — no more.
//
// Patterns (regex + brace-span analysis over one file's text,
// comments blanked, no Go toolchain/parser):
//   go-race-slot        single pending/current response slot
//                       overwritten by assignment and invoked
//                       (resolve/reject/handler call) from a
//                       different function, with no mutex and
//                       no request-id comparison — the Go
//                       analogue of the Keeper TON Connect
//                       response-slot race (r319/r320/r345):
//                       a second concurrent request overwrites
//                       the slot and approval resolves whoever
//                       currently occupies it (CWE-362, medium)
//   go-race-map         shared map (package var or struct
//                       field) written inside a `go func()`
//                       literal with another access elsewhere,
//                       no mutex/sync.Map in file (CWE-362)
//   go-race-counter     shared numeric package var / struct
//                       field incremented inside a `go func()`
//                       literal, no atomic/mutex in file; or
//                       quota TOCTOU: field compared against a
//                       limit/max/quota operand, lock released,
//                       field incremented later in the same
//                       function with no recheck under the
//                       write lock (r431) (CWE-362)
//   go-race-loopvar     loop variable captured by a `go func()`
//                       literal without parameter passing or
//                       per-iteration shadowing; or address of
//                       a range variable stored outside the
//                       loop (&item assigned to an outer var /
//                       field / slice element, no break after,
//                       no per-iteration shadow — r431, the
//                       pre-Go-1.22 aliasing shape). A race only
//                       under pre-Go-1.22 semantics (or
//                       GOEXPERIMENT=noloopvar); the detector
//                       cannot see the module go directive, so
//                       on modern modules this is a known FP
//                       class, declared (CWE-362)
//   go-race-chanclose   same channel expression closed at 2+
//                       sites with no sync.Once in file —
//                       double-close panic risk; mutually
//                       exclusive branches are a known FP
//                       class (CWE-362)
//   go-race-waitgroup   WaitGroup.Add inside the goroutine it
//                       counts, or Wait() before the first Add
//                       in the same function (CWE-366)
//
// Declared unmeasured (no fixture, not claimed): shared state
// declared in another file of the package; goroutines launched
// as `go obj.Method()` mutating receiver state (no func
// literal); mixed atomic/non-atomic access to one word;
// lock-ordering deadlock; WaitGroup Done-count excess (loop
// counts are not statically known); field recall on real code.
//
// Guards are file-level approximations, honestly: any mutex
// Lock/RLock or sync.Mutex field in the file suppresses the
// slot/map/counter patterns for that file, even if the mutex
// guards something else. That trades recall for precision;
// the Mattermost r365 sweep measures the cost. A match proves
// the shape is present in operator-supplied local text;
// reachability (two goroutines actually concurrent) stays
// unproven, so confidence is `potential`. Test files
// (_test.go) are scanned like any other text.
//
// Safety properties (tested): evidence carries only the
// matched shape with string literals blanked, truncated;
// finding_id deterministic; at most MAX_FINDINGS_PER_RECORD
// (100) with drops recorded in `errors`; content over
// MAX_CONTENT_CHARS (1,000,000) skipped; language gate via
// go-language-gate.js. Node stdlib only, no I/O.
'use strict';

const crypto = require('node:crypto');
const { normalizeRawFinding } = require('./normalized-record');
const { checkGoLanguageGate } = require('./go-language-gate');
const { blankComments } = require('./go-unsafe-patterns');

const MAX_CONTENT_CHARS = 1_000_000;
const MAX_FINDINGS_PER_RECORD = 100;
const DETECTOR_NAME = 'go-race-patterns';

const PATTERN_META = {
  'go-race-slot': {
    label: 'single pending-response slot overwritten without mutex or request-id check',
    vulnerability_type: 'race condition (response slot)', severity: 'medium', cwe_id: 'CWE-362',
    impact: 'A second concurrent request overwrites the single pending slot, so the approval/response for the first request resolves the second (or is lost) — the Keeper TON Connect misrouting shape.',
    remediation: 'Key pending requests by request id in a mutex-guarded map and verify the id on resolve; or serialize requests with a queue.',
  },
  'go-race-map': {
    label: 'shared map written from a goroutine without synchronization',
    vulnerability_type: 'race condition (concurrent map access)', severity: 'medium', cwe_id: 'CWE-362',
    impact: 'Concurrent map read/write in Go is a data race and can panic at runtime (fatal error: concurrent map writes), crashing the process.',
    remediation: 'Guard the map with sync.RWMutex, use sync.Map, or confine it to one goroutine owning the state via channels.',
  },
  'go-race-counter': {
    label: 'shared counter incremented from goroutines without atomic/mutex',
    vulnerability_type: 'race condition (lost update)', severity: 'medium', cwe_id: 'CWE-362',
    impact: 'Non-atomic increments from concurrent goroutines lose updates and are a data race under the Go memory model.',
    remediation: 'Use sync/atomic (atomic.Int64/Add) or a mutex around the increment.',
  },
  'go-race-loopvar': {
    label: 'loop variable captured by goroutine closure',
    vulnerability_type: 'race condition (loop variable capture)', severity: 'medium', cwe_id: 'CWE-362',
    impact: 'Under pre-Go-1.22 semantics every goroutine sees the final loop value, so work runs on the wrong item (or repeatedly on one item).',
    remediation: 'Pass the variable as a goroutine parameter or shadow it per iteration (v := v); on Go >= 1.22 modules this shape is safe.',
  },
  'go-race-chanclose': {
    label: 'same channel closed at multiple sites without sync.Once',
    vulnerability_type: 'race condition (double channel close)', severity: 'medium', cwe_id: 'CWE-362',
    impact: 'Closing an already-closed channel panics; two unsynchronized close sites (Stop/Shutdown, defer + explicit) can both run.',
    remediation: 'Close from a single owner, or guard the close with sync.Once.',
  },
  'go-race-waitgroup': {
    label: 'WaitGroup Add inside goroutine or Wait before Add',
    vulnerability_type: 'race condition (WaitGroup misuse)', severity: 'medium', cwe_id: 'CWE-366',
    impact: 'Add inside the goroutine races with Wait: Wait can return before the Add lands, so the program proceeds (or exits) with work unfinished; Wait before any Add is a no-op.',
    remediation: 'Call wg.Add before launching each goroutine (or Add(n) up front), Done via defer inside.',
  },
};

function isNonEmptyString(value) {
  return typeof value === 'string' && value.trim() !== '';
}

// Brace-balanced span starting at the '{' index.
function braceSpan(text, brace) {
  let depth = 0;
  for (let i = brace; i < text.length; i += 1) {
    if (text[i] === '{') depth += 1;
    else if (text[i] === '}') {
      depth -= 1;
      if (depth === 0) return { start: brace, end: i };
    }
  }
  return null;
}

// Named function/method spans (for enclosing-function evidence
// and cross-function checks).
function functionSpans(text) {
  const spans = [];
  const re = /\bfunc\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*\(/g;
  let match;
  while ((match = re.exec(text)) !== null) {
    const brace = text.indexOf('{', match.index);
    if (brace === -1) continue;
    const span = braceSpan(text, brace);
    if (span) spans.push({ ...span, name: match[1], declIndex: match.index });
  }
  return spans;
}

// `go func(params) { body }` literal spans with parameter names.
function goFuncSpans(text) {
  const spans = [];
  const re = /(?:\bgo\s+func|\.Go\s*\(\s*func)\s*\(([^)]*)\)\s*(?:\([^)]*\)\s*|[A-Za-z_][A-Za-z0-9_.]*\s+)?\{/g;
  let match;
  while ((match = re.exec(text)) !== null) {
    const brace = match.index + match[0].length - 1;
    const span = braceSpan(text, brace);
    if (!span) continue;
    const params = new Set();
    for (const part of match[1].split(',')) {
      const name = part.trim().split(/\s+/)[0];
      if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) params.add(name);
    }
    spans.push({ ...span, params, declIndex: match.index, errgroup: match[0].startsWith('.') });
  }
  return spans;
}

function enclosingSpan(spans, index) {
  let best = null;
  for (const span of spans) {
    if (index >= span.start && index <= span.end
        && (!best || span.end - span.start < best.end - best.start)) best = span;
  }
  return best;
}

function lineColumn(text, index) {
  const before = text.slice(0, index);
  return { line: before.split('\n').length, column: index - before.lastIndexOf('\n') };
}

function evidenceText(snippet) {
  const blanked = snippet
    .replace(/"(?:\\.|[^"\\])*"/g, '"..."')
    .replace(/`[^`]*`/g, '`...`')
    .replace(/\s+/g, ' ')
    .trim();
  return blanked.length > 90 ? `${blanked.slice(0, 87)}...` : blanked;
}

function findingIdFor(patternId, line, column, match) {
  const digest = crypto.createHash('sha256')
    .update(`${DETECTOR_NAME}:${patternId}:${line}:${column}:${match}`, 'utf8')
    .digest('hex');
  return `${DETECTOR_NAME}-${digest.slice(0, 16)}`;
}

const IDENT = '[A-Za-z_][A-Za-z0-9_]*';

function scanRecord(record, tool) {
  if (!isNonEmptyString(record.content)) {
    throw new Error(`${DETECTOR_NAME}: record has no non-empty string "content" to scan.`);
  }
  if (record.content.length > MAX_CONTENT_CHARS) {
    throw new Error(`${DETECTOR_NAME}: content exceeds the ${MAX_CONTENT_CHARS} character limit.`);
  }
  if (record.source !== undefined && record.source !== null && !isNonEmptyString(record.source)) {
    throw new Error(`${DETECTOR_NAME}: "source" must be a non-empty string when present.`);
  }
  checkGoLanguageGate(record, DETECTOR_NAME);
  const source = isNonEmptyString(record.source) ? record.source : null;
  const text = blankComments(record.content);
  const fns = functionSpans(text);
  const goFns = goFuncSpans(text);

  const hasMutex = /\bsync\.(?:RW)?Mutex\b/.test(text) || /\.(?:Lock|RLock)\s*\(/.test(text);
  const hasAtomic = /\bsync\/atomic\b/.test(text) || /\batomic\.(?:Add|Load|Store|Swap|CompareAndSwap)/.test(text);
  const hasOnce = /\bsync\.Once\b/.test(text) || /\.once\.Do\s*\(/i.test(text);

  const hits = [];
  const addHit = (pattern, index, snippet) => hits.push({ pattern, index, snippet });

  // Shared declarations: package-level vars and struct fields.
  // name -> { kind: 'map'|'counter'|'other', declIndex }
  const shared = new Map();
  const noteShared = (name, kind, index) => {
    if (!shared.has(name)) shared.set(name, { kind, declIndex: index });
  };
  for (const m of text.matchAll(new RegExp(`^var\\s+(${IDENT})\\s+(map\\s*\\[|${IDENT})`, 'gm'))) {
    noteShared(m[1], m[2].startsWith('map') ? 'map'
      : /^(?:int|int8|int16|int32|int64|uint|uint8|uint16|uint32|uint64|uintptr|float32|float64)$/.test(m[2])
        ? 'counter' : 'other', m.index);
  }
  for (const m of text.matchAll(new RegExp(`^var\\s+(${IDENT})\\s*=\\s*(?:make\\s*\\(\\s*)?map\\s*\\[`, 'gm'))) {
    noteShared(m[1], 'map', m.index);
  }
  for (const m of text.matchAll(/\btype\s+[A-Za-z_][A-Za-z0-9_]*\s+struct\s*\{/g)) {
    const span = braceSpan(text, m.index + m[0].length - 1);
    if (!span) continue;
    const body = text.slice(span.start, span.end);
    for (const field of body.matchAll(new RegExp(`(?:^|[{;\\n])\\s*(${IDENT})(?:\\s*,\\s*${IDENT})*\\s+(map\\s*\\[|${IDENT})`, 'g'))) {
      noteShared(field[1], field[2].startsWith('map') ? 'map'
        : /^(?:int|int8|int16|int32|int64|uint|uint8|uint16|uint32|uint64|uintptr|float32|float64)$/.test(field[2])
          ? 'counter' : 'other', span.start);
    }
  }

  // go-race-slot: pending/current slot assigned in one function,
  // invoked (resolve/reject or direct call) from another, no
  // mutex, no id comparison on the slot.
  if (!hasMutex) {
    const slotRe = new RegExp(
      `(?:(${IDENT})\\.)?((?:pending|current|active)[A-Za-z0-9_]*|${IDENT}(?:Pending|Current|Active)[A-Za-z0-9_]*)\\s*=(?!=)\\s*([^\\n;]+)`, 'g');
    for (const m of text.matchAll(slotRe)) {
      const slot = m[2];
      if (/^\s*nil\b/.test(m[3])) continue;
      const assignFn = enclosingSpan(fns, m.index);
      if (!assignFn) continue;
      // Declaration lines (struct field / var) are not overwrites.
      if (/\b(?:type|var)\b[^\n]*$/.test(text.slice(Math.max(0, m.index - 80), m.index))) continue;
      const idCheck = new RegExp(`${slot}\\s*\\.\\s*id\\s*(?:==|!=)|(?:==|!=)\\s*${IDENT}\\s*\\.\\s*id\\b`).test(text)
        || new RegExp(`\\b${slot}ID\\s*(?:==|!=)`).test(text);
      if (idCheck) continue;
      const invokeRe = new RegExp(
        `(?:${IDENT}\\.)?${slot}\\s*\\.\\s*(?:resolve|reject|Resolve|Reject)\\s*\\(|(?:^|[^.\\w])${slot}\\s*\\(`, 'gm');
      for (const inv of text.matchAll(invokeRe)) {
        const invFn = enclosingSpan(fns, inv.index);
        if (invFn && invFn !== assignFn) {
          addHit('go-race-slot', m.index, text.slice(m.index, m.index + m[0].length));
          break;
        }
      }
    }
  }

  // go-race-map / go-race-counter: write inside a go-func
  // literal to shared state, no mutex (map) / no atomic+mutex
  // (counter); map also needs another access outside that
  // literal so a purely local handoff does not match.
  for (const [name, decl] of shared) {
    if (decl.kind !== 'map' && decl.kind !== 'counter') continue;
    if (decl.kind === 'map' && hasMutex) continue;
    if (decl.kind === 'counter' && (hasMutex || hasAtomic)) continue;
    const accessRe = decl.kind === 'map'
      ? new RegExp(`(?:${IDENT}\\.)?${name}\\s*\\[[^\\]]*\\]\\s*(?:\\+\\+|--|[-+*/]?=(?!=))`, 'g')
      : new RegExp(`(?:${IDENT}\\.)?${name}\\s*(?:\\+\\+|--|[-+]=)`, 'g');
    for (const m of text.matchAll(accessRe)) {
      const goFn = enclosingSpan(goFns, m.index);
      if (!goFn) continue;
      if (decl.kind === 'map') {
        const otherAccess = new RegExp(`(?:${IDENT}\\.)?${name}\\s*\\[`, 'g');
        let elsewhere = false;
        for (const a of text.matchAll(otherAccess)) {
          if (a.index < goFn.start || a.index > goFn.end) { elsewhere = true; break; }
        }
        // Fan-out: the goroutine literal is launched from a
        // loop (errgroup downloadFrom shape, r370), so copies
        // of it write the same map concurrently with each other
        // even when no access exists outside the literal.
        if (!elsewhere) {
          for (const lm of text.matchAll(/\bfor\b[^\n{]*\{/g)) {
            const span = braceSpan(text, lm.index + lm[0].length - 1);
            if (span && goFn.declIndex >= span.start && goFn.declIndex <= span.end) {
              elsewhere = true; break;
            }
          }
        }
        if (!elsewhere) continue;
      }
      addHit(decl.kind === 'map' ? 'go-race-map' : 'go-race-counter',
        m.index, text.slice(m.index, m.index + m[0].length));
      break; // one hit per shared name per file
    }
  }

  // go-race-loopvar: for-loop vars captured by a go-func literal
  // inside the loop body, not passed as params, not shadowed.
  const loopRe = /\bfor\s+(?:([A-Za-z_][A-Za-z0-9_]*(?:\s*,\s*[A-Za-z_][A-Za-z0-9_]*)?)\s*:=\s*range\b|([A-Za-z_][A-Za-z0-9_]*)\s*:=)/g;
  for (const m of text.matchAll(loopRe)) {
    const vars = (m[1] || m[2] || '').split(',').map((v) => v.trim()).filter((v) => v && v !== '_');
    if (vars.length === 0) continue;
    const brace = text.indexOf('{', m.index);
    if (brace === -1) continue;
    const loopSpan = braceSpan(text, brace);
    if (!loopSpan) continue;
    for (const goFn of goFns) {
      if (goFn.errgroup) continue;
      if (goFn.declIndex < loopSpan.start || goFn.declIndex > loopSpan.end) continue;
      const beforeGo = text.slice(loopSpan.start, goFn.declIndex);
      const body = text.slice(goFn.start, goFn.end);
      const captured = vars.filter((v) => !goFn.params.has(v)
        && !new RegExp(`\\b${v}\\s*:=\\s*${v}\\b`).test(beforeGo)
        && new RegExp(`\\b${v}\\b`).test(body));
      if (captured.length > 0) {
        addHit('go-race-loopvar', goFn.declIndex,
          `go func() captures loop variable ${captured.join(', ')}`);
      }
    }
  }

  // go-race-counter quota TOCTOU (r431): a shared counter
  // field is compared against a limit/max/quota operand, the
  // lock is released, and the same field is incremented later
  // in the same function without rechecking under the write
  // lock — concurrent callers all pass the check before any
  // increment lands (goshs shape). Check+increment inside one
  // lock section (the patched reservation form), a recheck
  // after the final Lock, and atomic counters stay silent.
  if (!hasAtomic) {
    for (const [name, decl] of shared) {
      if (decl.kind !== 'counter') continue;
      const cmpRe = new RegExp(
        `(?:${IDENT}\\.)?${name}\\s*(?:<|<=|>|>=)\\s*(?:${IDENT}\\.)?(${IDENT})`
        + `|(?:${IDENT}\\.)?(${IDENT})\\s*(?:<|<=|>|>=)\\s*(?:${IDENT}\\.)?${name}\\b`, 'g');
      const incRe = new RegExp(
        `(?:${IDENT}\\.)?${name}\\s*(?:\\+\\+|\\+=\\s*1\\b)`, 'g');
      for (const fn of fns) {
        const body = text.slice(fn.start, fn.end + 1);
        const comparisons = [...body.matchAll(cmpRe)]
          .filter((m) => /limit|max|quota|cap/i.test(m[1] || m[2] || ''));
        if (comparisons.length === 0) continue;
        for (const inc of body.matchAll(incRe)) {
          const before = comparisons.filter((m) => m.index < inc.index);
          if (before.length === 0) continue;
          const check = before[before.length - 1];
          const between = body.slice(check.index, inc.index);
          // The check must actually be released before the
          // increment: an RUnlock, or an Unlock followed by a
          // fresh Lock. An Unlock inside the early-return
          // branch of a check held under Lock (patched
          // reservation) is neither.
          const released = /\.RUnlock\s*\(/.test(between)
            || /\.Unlock\s*\([\s\S]*\.Lock\s*\(/.test(between);
          if (!released) continue;
          // Recheck guard: a fresh comparison of the field
          // after the last Lock before the increment closes
          // the window (reservation under write lock).
          const lastLock = Math.max(
            between.lastIndexOf('.Lock('), between.lastIndexOf('.Lock ('));
          const tail = lastLock === -1 ? between : between.slice(lastLock);
          const recheck = new RegExp(
            `(?:${IDENT}\\.)?${name}\\s*(?:<|<=|>|>=|==|!=)`);
          if (lastLock !== -1 && recheck.test(tail)) continue;
          addHit('go-race-counter', fn.start + inc.index,
            text.slice(fn.start + inc.index, fn.start + inc.index + inc[0].length)
            + ' after released limit check');
          break;
        }
      }
    }
  }

  // go-race-loopvar address capture (r431): &rangeVar stored
  // into an outer variable/field/slice element inside the
  // loop, loop keeps running (no break after the store) and
  // no per-iteration shadow — pre-Go-1.22 every store aliases
  // the one loop variable, so the escaped pointer ends up
  // naming the final iteration (goxmldsig shape). &slice[i]
  // (patched form), shadowed copies, immediate in-iteration
  // use, and store-then-break stay silent. Only the direct
  // &rangeVar form counts: &rangeVar.Field is excluded (r432
  // Mattermost sweep: 3/3 such hits were field addresses
  // through pointer elements, pointing into the heap object,
  // not the loop variable; a value-struct field alias is
  // indistinguishable textually and stays a named miss).
  for (const m of text.matchAll(loopRe)) {
    const vars = (m[1] || m[2] || '').split(',').map((v) => v.trim()).filter((v) => v && v !== '_');
    if (vars.length === 0) continue;
    const brace = text.indexOf('{', m.index);
    if (brace === -1) continue;
    const loopSpan = braceSpan(text, brace);
    if (!loopSpan) continue;
    const body = text.slice(loopSpan.start, loopSpan.end + 1);
    for (const v of vars) {
      if (new RegExp(`\\b${v}\\s*:=\\s*${v}\\b`).test(body)) continue;
      const storeRe = new RegExp(
        `(?:^|[\\n;{}])\\s*(${IDENT}(?:\\.${IDENT})?(?:\\[[^\\]]*\\])?)\\s*=(?!=)\\s*&${v}(?![\\w.])`, 'g');
      for (const store of body.matchAll(storeRe)) {
        if (store[1] === v) continue;
        const after = body.slice(store.index + store[0].length);
        if (/\bbreak\b/.test(after)) continue;
        addHit('go-race-loopvar', loopSpan.start + store.index,
          `&${v} stored outside loop iteration`);
        break;
      }
    }
  }

  // go-race-chanclose: same channel closed at 2+ sites, no Once.
  // A CAS-guarded close (atomic.CompareAndSwap on a closed
  // flag) is the sync.Once equivalent; suppress file-wide.
  const hasCasGuard = /atomic\.CompareAndSwap/.test(text);
  if (!hasOnce && !hasCasGuard) {
    const closes = new Map();
    for (const m of text.matchAll(new RegExp(`\\bclose\\s*\\(\\s*(${IDENT}(?:\\.${IDENT})*)\\s*\\)`, 'g'))) {
      // A bare local name is a different channel in each
      // function (tchan/pchan/done recur across a file), so
      // group locals by enclosing function; a field
      // expression (w.done) is the same channel file-wide.
      const fn = enclosingSpan(fns, m.index);
      const key = m[1].includes('.') ? m[1] : `${m[1]}@${fn ? fn.start : -1}`;
      if (!closes.has(key)) closes.set(key, { chan: m[1], sites: [] });
      closes.get(key).sites.push(m.index);
    }
    for (const { chan, sites } of closes.values()) {
      if (sites.length >= 2) {
        addHit('go-race-chanclose', sites[1], `close(${chan}) at ${sites.length} sites`);
      }
    }
  }

  // go-race-waitgroup: Add inside a go-func literal, or Wait
  // before the first Add of the same receiver in one function.
  const wgNames = new Set();
  for (const m of text.matchAll(new RegExp(`(${IDENT})\\s+(?:\\*)?sync\\.WaitGroup\\b`, 'g'))) wgNames.add(m[1]);
  for (const m of text.matchAll(new RegExp(`(${IDENT})\\s*:=\\s*&?sync\\.WaitGroup\\b`, 'g'))) wgNames.add(m[1]);
  const isWaitGroup = (recv) => wgNames.has(recv.split('.').pop())
    || /^(?:wg|waitGroup|waitgroup)$/i.test(recv.split('.').pop());
  const wgAddRe = new RegExp(`(${IDENT}(?:\\.${IDENT})?)\\.Add\\s*\\(`, 'g');
  for (const m of text.matchAll(wgAddRe)) {
    if (isWaitGroup(m[1]) && enclosingSpan(goFns, m.index)) {
      addHit('go-race-waitgroup', m.index, `${m[1]}.Add(...) inside goroutine`);
    }
  }
  const literalSpans = [];
  for (const m of text.matchAll(/\bfunc\s*\([^)]*\)\s*(?:\([^)]*\)\s*)?\{/g)) {
    const span = braceSpan(text, m.index + m[0].length - 1);
    if (span) literalSpans.push(span);
  }
  for (const fn of fns) {
    const body = text.slice(fn.start, fn.end);
    const waits = [...body.matchAll(new RegExp(`(${IDENT}(?:\\.${IDENT})?)\\.Wait\\s*\\(`, 'g'))];
    for (const wait of waits) {
      if (!isWaitGroup(wait[1])) continue;
      if (enclosingSpan(literalSpans, fn.start + wait.index)) continue;
      const addRe = new RegExp(`${wait[1].replace(/\./g, '\\.')}\\.Add\\s*\\(`);
      const firstAdd = body.search(addRe);
      if (firstAdd !== -1 && wait.index < firstAdd) {
        addHit('go-race-waitgroup', fn.start + wait.index,
          `${wait[1]}.Wait() before first Add in ${fn.name}`);
      }
    }
  }

  hits.sort((a, b) => a.index - b.index);
  const seen = new Set();
  const rawFindings = [];
  let truncated = 0;
  for (const hit of hits) {
    const { line, column } = lineColumn(text, hit.index);
    const value = evidenceText(hit.snippet);
    const key = `${hit.pattern}:${line}:${column}:${value}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (rawFindings.length >= MAX_FINDINGS_PER_RECORD) { truncated += 1; continue; }
    const meta = PATTERN_META[hit.pattern];
    const enclosing = enclosingSpan(fns, hit.index);
    const where = source
      ? `source "${source}", line ${line}, column ${column}`
      : `line ${line}, column ${column}`;
    rawFindings.push({
      finding_id: findingIdFor(hit.pattern, line, column, value),
      title: `Go ${meta.label} in supplied text`,
      vulnerability_type: meta.vulnerability_type,
      description: `A ${meta.label} (${hit.pattern}) was found in operator-supplied Go text at ${where}${enclosing ? ` in function ${enclosing.name}` : ''}. The detector scans only the text it is handed and never executes it; actual concurrency/reachability is unproven — verify out of band (e.g. go test -race on the owning package) before reporting.`,
      impact: meta.impact,
      remediation: meta.remediation,
      severity: meta.severity,
      cwe_id: meta.cwe_id,
      steps_to_reproduce: [
        `Run \`sentinel detect --detector ${DETECTOR_NAME} --input <record.json>\` over the record carrying the text.`,
        `Observe the finding for ${hit.pattern} at ${where}.`,
        'Verify out of band whether the shared state is actually reached concurrently before reporting.',
      ],
      proof_of_concept: `Matched ${hit.pattern} at ${where}: ${value}`,
      evidence: [{
        type: 'pattern-match', pattern: hit.pattern, line, column, match: value,
        ...(enclosing ? { enclosing_function: enclosing.name } : {}),
        ...(source ? { source } : {}),
      }],
      discovery_tool: tool || DETECTOR_NAME,
      ...(isNonEmptyString(record.session_id) ? { session_id: record.session_id } : {}),
      ...(isNonEmptyString(record.target_id) ? { target_id: record.target_id } : {}),
      ...(isNonEmptyString(record.asset_id) ? { asset_id: record.asset_id } : {}),
    });
  }
  return { rawFindings, truncated };
}

function goRacePatternsDetector(input, defaults) {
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
        throw new Error(`${DETECTOR_NAME}: each record must be an object with a "content" string.`);
      }
      const { rawFindings, truncated } = scanRecord(record, tool);
      for (const raw of rawFindings) findings.push(normalizeRawFinding(raw, defaults));
      if (truncated > 0) {
        errors.push(`${DETECTOR_NAME}: ${truncated} additional match${truncated === 1 ? '' : 'es'} truncated in this record (first ${MAX_FINDINGS_PER_RECORD} reported).`);
      }
    } catch (error) {
      skipped += 1;
      errors.push(error instanceof Error ? error.message : String(error));
    }
  }
  return { findings, skipped, errors };
}

module.exports = goRacePatternsDetector;
module.exports.goRacePatternsDetector = goRacePatternsDetector;
module.exports.PATTERN_META = PATTERN_META;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = findingIdFor;
