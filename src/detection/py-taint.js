// Shared Python taint analyzer (Phase 5, round 130).
//
// Extracted from `src/detection/tainted-pickle.js` (round
// 115), which embedded this analyzer inline because it
// was the only Python detector. The second Python
// detector (`tainted-py-command-execution`, this round)
// needs the same sources, taint flow, inter-procedural
// analysis, and sanitizer modeling with different sinks,
// so the analyzer now lives here once, configured per
// detector — the same pattern as the shared PHP analyzer
// (`src/detection/php-taint.js`, round 116), whose
// config shape this mirrors: { sinks, checkSink,
// sanitizerCalls, sanitizerMethods, optionsGate }.
//
// The analyzer parses the `content` string of a local
// input record as Python (hand-written stdlib-only subset
// parser, `src/detection/py-parser.js` — never a regex,
// never executed) and tracks taint from function
// parameters, `input()`, `sys.argv`, and Flask `request`
// attributes to the configured sinks, reporting a sink
// call only when its judged argument is tainted or the
// call is reached through an alias — never carrying a
// literal value or a source line into a finding; every
// finding is confidence `potential` because the analyzer
// cannot prove the call is reachable or
// attacker-controlled. See docs/python-parser-v1.md for
// the parser scope.
//
// This is a SEPARATE analysis path: it runs on the
// Python subset AST, NOT on the JavaScript taint engine
// (`src/detection/taint-engine.js`), which is
// JavaScript-specific — its identifiers, member
// expressions, call shapes, import forms, and source
// model are all JavaScript. Reusing it for Python would
// mean lying about what the engine models. The only
// shared code is the finding-id helper (findingIdFor),
// the content / finding caps, and the finding normalizer
// (normalizeRawFinding) — all language-neutral. Each
// detector builds its own envelope following
// createTaintDetector's pattern, because that factory's
// scanRecord parses JavaScript and runs TaintAnalyzer;
// a Python detector's scanRecord parses Python instead.
// The CLI and the finding record look identical to a
// caller either way.
//
// Analysis model (Python taint, modeled on the shared
// JavaScript engine's rules — round 101's inter-procedural
// pass and sanitizer modeling, adapted to Python):
// - Sources: every function parameter (the round-95
//   fallback: a helper never called, or called only with
//   clean arguments, is still analyzed with parameters as
//   sources), `input()`, `sys.argv` (any member /
//   subscript of it), and Flask `request.args` / `form` /
//   `data` / `json` / `values` / `files` / `cookies` /
//   `get_json()` / `get_data()` (also via `flask.request`
//   and a `from flask import request as <alias>` binding).
//   `os.environ` is NOT a source (operator-controlled
//   configuration, not attacker input) — pinned by tests.
// - Taint flows through assignments (including tuple
//   unpacking), augmented assignment, for-loop targets,
//   with-targets, attribute / subscript access, binary /
//   boolean / comparison / conditional expressions,
//   containers, f-string interpolations, and unknown
//   function calls (a call is tainted when any argument
//   is tainted). Branches join by union (a name tainted
//   in either branch stays tainted); a loop body is
//   analyzed once and joined the same way.
// - Inter-procedural: a call to a known module-level (or
//   nested) function propagates taint into the callee's
//   parameters and through its return value, with the
//   chain proving the flow; analyses are memoized per
//   (function, tainted-parameter mask), recursion is cut
//   by an in-progress set, and the call-graph depth is
//   capped at 8 (the JavaScript engine's cap). Methods
//   (`self.helper(...)`) are NOT resolved through the
//   call graph — the same limit the JavaScript engine
//   carries.
// - Sanitizers are per-detector (the config's
//   sanitizerCalls / sanitizerMethods); encoding and
//   content-preserving calls do not cleanse.
//
// A sink call is reported in two kinds:
//   - 'tainted-arg': a direct member call (`pickle.loads`)
//     whose judged argument is tainted — and likewise an
//     UNBOUND bare name that is itself a sink (`eval(code)`
//     with no binding: the builtin), which judges its
//     argument the same way.
//   - 'aliased-call': a sink reached through a name
//     binding (`from pickle import loads`, `ld =
//     pickle.loads`) — reported with ANY argument, the
//     same rule the JavaScript engine applies to aliased
//     sinks, because the binding proves the call IS the
//     sink. A bare name with no binding is NOT an alias,
//     so it does not get the any-argument rule.
// A direct sink call with a clean argument is NOT
// reported. A per-sink options gate (config.optionsGate,
// returning true when the call is clean — the `yaml.load`
// SafeLoader gate, the `subprocess` shell=False gate)
// runs before the judged-argument test.
//
// Method sinks (round 144): a detector whose sinks are
// methods on a locally created object — `conn.search`
// on an LDAP connection — cannot use the import-bound
// member-chain rule, because the receiver is a local
// name, not a module. The config's
// `connectionConstructors` table ({ canonical
// constructor: { method: { sink, argIndex, keywords } }
// }) enables a minimal, opt-in method resolution: the
// analyzer tracks, per state, which local names are
// bound to a known constructor call
// (`ldap3.Connection(...)`, `ldap.initialize(...)`,
// including the from-import forms and aliases — `c =
// conn` copies the binding), and a call `obj.method(...)`
// is a sink only when `obj` is a bare name bound to one
// of the constructors and `method` is in that
// constructor's table. A bare `search(...)` with no
// binding is NOT a sink (the name is too generic — the
// same rule as a bare `get` in the SSRF detector).
// Reassigning the name to anything else clears the
// binding, so a name reused for a non-LDAP object does
// not resolve. Module-level bindings are collected
// before analysis (like the module aliases) and merged
// after the module walk, so a connection created at
// module level is visible inside functions; branch
// joins keep a binding only when both branches agree.
// Method sinks report kind 'tainted-arg' — the binding
// proves the receiver IS a connection, but the judged
// argument must still be tainted. Not modeled: a
// connection passed as a function parameter (no
// constructor call in scope), `self.conn.search(...)`
// (an attribute receiver, not a bare name), a chained
// constructor call (`ldap3.Connection(...).search(...)`),
// and a method alias (`s = conn.search`).
// A sink's judged argument may be named by several
// keywords (the `filter` argument of an LDAP search is
// `search_filter` in ldap3 and `filterstr` in
// python-ldap); a hit may therefore carry `keywords`
// (an array) instead of the single `keyword` — the
// judged-argument selection tries the keywords in
// order.
//
// Safety properties (tested, not assumed): a raw hit
// carries only the sink name, position, and a taint chain
// of IDENTIFIER NAMES, never a literal value or a source
// line; one hit per distinct sink call site per record;
// caps, determinism, and the no-regex-fallback rule are
// enforced by this module's analyzer.
//
// Node stdlib only. Synchronous, deterministic, no I/O.
'use strict';

const parsePython = require('./py-parser.js');
const {
  MAX_CONTENT_CHARS,
  MAX_FINDINGS_PER_RECORD,
  findingIdFor,
} = require('./taint-engine.js');

// Flask request attributes that carry attacker input
// (any member / subscript of one of these is tainted).
const REQUEST_ATTRS = new Set([
  'args', 'form', 'data', 'json', 'values', 'files',
  'cookies', 'get_json', 'get_data',
]);

const CLEAN = Object.freeze({ tainted: false, chain: [] });

// Call-graph depth cap (the JavaScript engine's cap).
const MAX_CALL_DEPTH = 8;

// --- AST helpers ---------------------------------------------------------

// The dotted member chain of an expression, or null when
// it is not a pure name / attribute / subscript chain
// (`sys.argv[1]` -> 'sys.argv'; `request.args.get` ->
// 'request.args.get'). The subscript index is ignored —
// the chain is about the rooted object, not the key.
function memberChain(node) {
  if (!node || typeof node !== 'object') return null;
  if (node.type === 'Name') return node.id;
  if (node.type === 'Attribute') {
    const base = memberChain(node.value);
    return base === null ? null : `${base}.${node.attr}`;
  }
  if (node.type === 'Subscript') return memberChain(node.value);
  return null;
}

// Resolve the first segment of a dotted chain through
// the import bindings (`pk.loads` -> 'pickle.loads' when
// `pk` is bound to 'pickle'; `loads` -> 'pickle.loads'
// when bound by a from-import). An unbound first segment
// resolves to itself.
function resolveChain(chain, bindings) {
  if (!chain) return null;
  const dot = chain.indexOf('.');
  const first = dot === -1 ? chain : chain.slice(0, dot);
  const bound = bindings.get(first);
  if (bound === undefined) return chain;
  return dot === -1 ? bound : bound + chain.slice(dot);
}

// Is this resolved chain a taint source? Returns the
// source name, or null. `sys.argv` (any suffix) and
// Flask request attributes (via `request`, `flask.request`,
// or a `from flask import request as <alias>` binding —
// the binding is already applied by resolveChain, so the
// chain arrives as 'flask.request.args', ...).
function sourceOfChain(chain) {
  if (!chain) return null;
  if (chain === 'sys.argv' || chain.startsWith('sys.argv.')) return 'sys.argv';
  const parts = chain.split('.');
  let rest = null;
  if (parts[0] === 'request') rest = parts.slice(1);
  else if (parts[0] === 'flask' && parts[1] === 'request') rest = parts.slice(2);
  if (rest && rest.length > 0 && REQUEST_ATTRS.has(rest[0])) return 'request';
  return null;
}

// Append a name to a taint chain (no consecutive
// duplicates — `x = x` does not grow the chain).
function chainWith(chain, name) {
  if (chain.length > 0 && chain[chain.length - 1] === name) return chain;
  return [...chain, name];
}

// Build a checkSink function from a sink table:
// { 'canonical.sink': { label, keyword, argIndex } }.
// Returns { sink, argIndex, keyword } for a call whose
// resolved member chain names a sink, or null. The
// judged argument is positional `argIndex` (default 0),
// or the named `keyword` when fewer positionals are
// given. A bare name resolves only through a binding —
// an unbound bare name is not a sink.
function sinkCheckerFromTable(sinks) {
  return function checkSink(node, state) {
    const chain = memberChain(node.func);
    const resolved = resolveChain(chain, state.bindings);
    if (!resolved || !sinks[resolved]) return null;
    const entry = sinks[resolved];
    return {
      sink: resolved,
      argIndex: entry.argIndex || 0,
      keyword: entry.keyword || null,
    };
  };
}

// Build a checkSink function from a
// connection-constructor table:
// { 'canonical.Constructor': { method: { sink, argIndex,
// keywords } } }.
// Returns { sink, argIndex, keywords } for a call
// `obj.method(...)` whose receiver is a BARE NAME bound
// in state.objectBindings to one of the constructors and
// whose method is in that constructor's table, or null.
// A bare `search(...)` with no binding is NOT a sink —
// the name is too generic to attribute without a
// binding. An attribute receiver (`self.conn.search`)
// is not resolved either: only a bare name is tracked
// (see the module header's method-sink section).
function methodSinkCheckerFromTable(connectionConstructors) {
  return function checkSink(node, state) {
    if (!node.func || node.func.type !== 'Attribute') return null;
    const receiver = memberChain(node.func.value);
    if (!receiver) return null;
    const constructor = state.objectBindings.get(receiver);
    if (!constructor) return null;
    const methods = connectionConstructors[constructor];
    if (!methods) return null;
    const entry = methods[node.func.attr];
    if (!entry) return null;
    return {
      sink: entry.sink,
      argIndex: entry.argIndex || 0,
      keyword: entry.keyword || null,
      keywords: entry.keywords || null,
    };
  };
}

// --- Analyzer ------------------------------------------------------------

// One analysis of a function body (or the module body):
// a taint environment (name -> { tainted, chain }) and
// the local import bindings. Entries are immutable —
// every update replaces the entry, so branch clones
// never alias each other's state.
//
// Config: { sinks, checkSink, sanitizerCalls,
// sanitizerMethods, optionsGate, connectionConstructors }
// — see the module header. `sinks` is the canonical
// sink table (used for alias resolution); `checkSink`
// decides whether a call node is a sink hit;
// `optionsGate(sink, node, state)` returns true when a
// sink call is clean (may be null when the detector has
// no gate); `connectionConstructors` is the optional
// method-resolution table (round 144 — absent for
// detectors whose sinks resolve through import
// bindings alone).
class PyTaintAnalyzer {
  constructor(program, config) {
    this.program = program;
    this.config = config;
    // name -> FunctionDef (module-level and nested; a
    // later definition wins when names collide).
    this.functions = new Map();
    // Module-level import bindings: local name ->
    // dotted target ('pickle', 'pickle.loads',
    // 'flask.request', 'sys.argv', ...). A plain
    // `import a.b` binds the top-level name `a` to `a`
    // (round 137 fix); an `as` alias binds the full
    // dotted module.
    this.bindings = new Map();
    this.collectDefinitions(program.body);
    // Module-level alias bindings from assignments
    // (`p = pickle`, `ld = pickle.loads`), collected in
    // source order before any analysis so function
    // analyses see them. Flow-insensitive may-alias: a
    // name rebound in a branch keeps its sink binding.
    this.collectModuleAliases();
    // Module-level connection-object bindings (`conn =
    // ldap3.Connection(...)`), collected the same way so
    // a connection created at module level is visible
    // inside functions even before the module walk
    // reaches the assignment (round 144; a no-op when
    // the config has no connectionConstructors table).
    this.connectionBindings = new Map();
    this.collectModuleConnections();
    // Memoized function analyses: `${name}|${mask}` ->
    // { returnsTainted }. Findings are reported to the
    // global list as they are found (deduped by site).
    this.memo = new Map();
    this.inProgress = new Set();
    this.findings = [];
    this.seenFindings = new Set();
  }

  collectDefinitions(statements) {
    for (const stmt of statements || []) {
      if (!stmt || typeof stmt !== 'object') continue;
      if (stmt.type === 'FunctionDef') {
        this.functions.set(stmt.name, stmt);
        this.collectDefinitions(stmt.body);
        continue;
      }
      if (stmt.type === 'Import') {
        for (const entry of stmt.names) {
          // A plain `import a.b` binds the TOP-LEVEL name
          // `a` (Python binds `a`, not `a.b`) — so the
          // chain `a.b.f` resolves to itself. Only an
          // `as` alias binds the full dotted module
          // (`import a.b as ab` -> `ab` is `a.b`). The
          // old binding (`a` -> `a.b`) double-prefixed
          // every dotted chain (`a.b.f` ->
          // `a.b.b.f`), so no sink under a dotted module
          // (`urllib.request.urlopen`,
          // `http.client.HTTPConnection`) ever resolved
          // from a plain import (round 137 fix).
          this.bindings.set(
            entry.alias || entry.module.split('.')[0],
            entry.alias ? entry.module : entry.module.split('.')[0],
          );
        }
        continue;
      }
      if (stmt.type === 'ImportFrom' && stmt.level === 0 && stmt.module) {
        for (const entry of stmt.names) {
          this.bindings.set(entry.alias || entry.name, `${stmt.module}.${entry.name}`);
        }
        continue;
      }
      // Recurse into compound statements for nested defs.
      for (const value of Object.values(stmt)) {
        if (Array.isArray(value)) this.collectDefinitions(value);
      }
    }
  }

  // Module-level alias bindings from assignments
  // (`p = pickle`, `ld = pickle.loads`), collected in
  // source order before any analysis so function
  // analyses see them. Flow-insensitive may-alias: a
  // name rebound in a branch keeps its sink binding.
  collectModuleAliases() {
    for (const stmt of this.program.body || []) {
      if (stmt.type !== 'Assign' && stmt.type !== 'AnnAssign') continue;
      const targets = stmt.type === 'Assign' ? stmt.targets : [stmt.target];
      const value = stmt.value;
      if (!value || targets.length !== 1) continue;
      const target = targets[0];
      if (!target || target.type !== 'Name') continue;
      const probe = {
        env: new Map(), bindings: this.bindings,
        returnsTainted: false, functionName: '<module>',
      };
      const resolved = this.resolveBindingTarget(value, probe);
      if (resolved) this.bindings.set(target.id, resolved);
    }
  }

  // Module-level connection-object bindings from
  // assignments (`conn = ldap3.Connection(...)`, `c =
  // conn`), collected in source order before any
  // analysis so function analyses see them. A no-op
  // when the config has no connectionConstructors table.
  // Flow-insensitive may-alias, like the module
  // aliases above: a name rebound later keeps its
  // connection binding here (the walk-time
  // bindTargets rule clears it on reassignment).
  collectModuleConnections() {
    if (!this.config.connectionConstructors) return;
    for (const stmt of this.program.body || []) {
      if (stmt.type !== 'Assign' && stmt.type !== 'AnnAssign') continue;
      const targets = stmt.type === 'Assign' ? stmt.targets : [stmt.target];
      const value = stmt.value;
      if (!value || targets.length !== 1) continue;
      const target = targets[0];
      if (!target || target.type !== 'Name') continue;
      const probe = {
        env: new Map(), bindings: this.bindings,
        objectBindings: this.connectionBindings,
        returnsTainted: false, functionName: '<module>',
      };
      const resolved = this.resolveConnectionTarget(value, probe);
      if (resolved) this.connectionBindings.set(target.id, resolved);
    }
  }

  // The canonical constructor a value expression
  // resolves to when it creates a tracked connection
  // object, or null. A call to a known constructor
  // (`ldap3.Connection(...)`, including the from-import
  // form `Connection(...)`) resolves to that
  // constructor; a bare name resolves through the
  // state's connection bindings (`c = conn` copies the
  // binding). Anything else — including a call to an
  // unknown function — is not a connection, so a
  // reassignment to it clears the binding.
  resolveConnectionTarget(node, state) {
    if (!node || typeof node !== 'object') return null;
    const constructors = this.config.connectionConstructors;
    if (!constructors) return null;
    if (node.type === 'Call') {
      const chain = memberChain(node.func);
      const resolved = resolveChain(chain, state.bindings);
      if (resolved && Object.prototype.hasOwnProperty.call(constructors, resolved)) return resolved;
      return null;
    }
    if (node.type === 'Name') {
      return state.objectBindings.get(node.id) || null;
    }
    return null;
  }

  // Import bindings declared inside one function body
  // (flow-insensitive: collected regardless of the branch
  // they sit in, exactly like the module-level table).
  collectFunctionImports(statements, bindings) {
    for (const stmt of statements || []) {
      if (!stmt || typeof stmt !== 'object') continue;
      if (stmt.type === 'Import') {
        for (const entry of stmt.names) {
          // Same top-level binding rule as the
          // module-level table above (round 137 fix):
          // plain `import a.b` binds `a`, an `as` alias
          // binds the full dotted module.
          bindings.set(
            entry.alias || entry.module.split('.')[0],
            entry.alias ? entry.module : entry.module.split('.')[0],
          );
        }
        continue;
      }
      if (stmt.type === 'ImportFrom' && stmt.level === 0 && stmt.module) {
        for (const entry of stmt.names) {
          bindings.set(entry.alias || entry.name, `${stmt.module}.${entry.name}`);
        }
        continue;
      }
      for (const value of Object.values(stmt)) {
        if (Array.isArray(value)) this.collectFunctionImports(value, bindings);
      }
    }
  }

  newState(fn) {
    const state = {
      env: new Map(),
      bindings: new Map(this.bindings),
      objectBindings: new Map(this.connectionBindings),
      returnsTainted: false,
      functionName: fn ? fn.name : '<module>',
    };
    if (fn) this.collectFunctionImports(fn.body, state.bindings);
    return state;
  }

  cloneState(state) {
    return {
      env: new Map(state.env),
      bindings: new Map(state.bindings),
      objectBindings: new Map(state.objectBindings),
      returnsTainted: state.returnsTainted,
      functionName: state.functionName,
    };
  }

  // Join branch states back into `state`: taint is the
  // union (a name tainted in either branch stays
  // tainted); an alias binding survives only when both
  // branches agree on it (a disagreement is dropped
  // rather than misattributed); a tainted return in
  // either branch marks the function as returning taint.
  // A connection-object binding follows the same
  // agreement rule as an alias binding.
  joinStates(state, branches) {
    for (const branch of branches) {
      for (const [name, entry] of branch.env) {
        const current = state.env.get(name);
        if (entry.tainted && (!current || !current.tainted)) {
          state.env.set(name, entry);
        }
      }
      for (const [name, target] of [...state.bindings]) {
        if (branch.bindings.get(name) !== target) state.bindings.delete(name);
      }
      for (const [name, target] of [...state.objectBindings]) {
        if (branch.objectBindings.get(name) !== target) state.objectBindings.delete(name);
      }
      if (branch.returnsTainted) state.returnsTainted = true;
    }
  }

  addFinding(raw) {
    const key = `${raw.sink}:${raw.line}:${raw.column}:${raw.kind}`;
    if (this.seenFindings.has(key)) return;
    this.seenFindings.add(key);
    this.findings.push(raw);
  }

  analyze() {
    const moduleState = this.newState(null);
    this.walkStatements(this.program.body, moduleState, 0);
    // Aliases discovered during the module walk (for
    // example inside a module-level branch) become
    // visible to function analyses too.
    for (const [name, target] of moduleState.bindings) {
      if (!this.bindings.has(name)) this.bindings.set(name, target);
    }
    // Connection bindings discovered or cleared during
    // the module walk REPLACE the constructor-time
    // collection: the walk is flow-sensitive (a
    // module-level reassignment to a non-LDAP object
    // clears the binding), so its final state is the
    // accurate one for the fallback pass. The memo is
    // cleared with it: a function analyzed during the
    // module walk (an inter-procedural call) was
    // memoized against the pre-merge bindings, and the
    // fallback pass must re-analyze it against the
    // merged ones. (Only the connection bindings
    // change after the walk — import bindings and
    // module aliases are fixed in the constructor — so
    // the clear costs a re-analysis only when a
    // connection binding moved.)
    this.connectionBindings = new Map(moduleState.objectBindings);
    this.memo.clear();
    // Fallback (the round-95 rule): every function is
    // analyzed once with ALL of its parameters tainted,
    // so a helper never called (or called only with
    // clean arguments) still reports a sink reachable
    // from a parameter. Sites already found by the
    // module-driven analysis are deduped by site.
    for (const fn of this.functions.values()) {
      const allParams = new Set(fn.params.map((p) => p.name));
      this.analyzeFunction(fn, allParams, 0);
    }
    return this.findings;
  }

  // Analyze one function with the given tainted
  // parameters; memoized per (function, mask). Returns
  // { returnsTainted }. Recursion is cut by the
  // in-progress set (a recursive call does not propagate
  // taint — a documented false negative, not a loop),
  // and the call-graph depth is capped.
  analyzeFunction(fn, taintedParams, depth) {
    const mask = [...taintedParams].sort().join(',');
    const key = `${fn.name}|${mask}`;
    if (this.memo.has(key)) return this.memo.get(key);
    if (this.inProgress.has(key) || depth > MAX_CALL_DEPTH) {
      return { returnsTainted: false };
    }
    this.inProgress.add(key);
    const state = this.newState(fn);
    for (const param of fn.params) {
      if (taintedParams.has(param.name)) {
        state.env.set(param.name, { tainted: true, chain: [param.name] });
      }
    }
    this.walkStatements(fn.body, state, depth);
    const result = { returnsTainted: state.returnsTainted };
    this.memo.set(key, result);
    this.inProgress.delete(key);
    return result;
  }

  // Bind assignment targets to a taint value. Tuple
  // targets bind element-wise when the value is a Tuple
  // of the same length; otherwise every target gets the
  // whole value's taint (a conservative approximation,
  // documented). A single Name target whose value
  // resolves to a module or a sink also records an
  // alias binding (`p = pickle`, `ld = pickle.loads`).
  bindTargets(targets, taint, state) {
    if (!targets) return;
    const list = targets.type === 'Tuple' ? targets.elts : [targets];
    // Element-wise tuple unpacking.
    if (list.length > 1 && taint.node && taint.node.type === 'Tuple'
      && taint.node.elts.length === list.length) {
      for (let i = 0; i < list.length; i += 1) {
        const elementTaint = this.analyzeExpr(taint.node.elts[i], state, 0);
        this.bindTargets(list[i], { ...elementTaint, node: taint.node.elts[i] }, state);
      }
      return;
    }
    for (const target of list) {
      if (!target) continue;
      if (target.type === 'Name') {
        state.env.set(target.id, {
          tainted: taint.tainted,
          chain: taint.tainted ? chainWith(taint.chain, target.id) : [],
        });
        // Alias binding: `p = pickle`, `ld = pickle.loads`.
        if (taint.node) {
          const aliasTarget = this.resolveBindingTarget(taint.node, state);
          if (aliasTarget) state.bindings.set(target.id, aliasTarget);
          // Connection-object binding (round 144):
          // `conn = ldap3.Connection(...)` records the
          // constructor; `c = conn` copies the binding;
          // any other value CLEARS it, so a name reused
          // for a non-LDAP object does not resolve.
          // A no-op when the config has no
          // connectionConstructors table.
          if (this.config.connectionConstructors) {
            const connTarget = this.resolveConnectionTarget(taint.node, state);
            if (connTarget) state.objectBindings.set(target.id, connTarget);
            else state.objectBindings.delete(target.id);
          }
        }
        continue;
      }
      if (target.type === 'Tuple' || target.type === 'List') {
        // Nested unpacking: every element gets the
        // whole value's taint (no element-wise mapping
        // without a matching Tuple value).
        this.bindTargets(target, taint, state);
        continue;
      }
      if (target.type === 'Starred') {
        this.bindTargets(target.value, taint, state);
        continue;
      }
      // Attribute / Subscript targets: the taint flows
      // into the object, not into a name — analyze the
      // target expression for nested sink calls, but do
      // not track the write (object-attribute taint is
      // not modeled; documented).
      this.analyzeExpr(target, state, 0);
    }
  }

  // The dotted target a value expression resolves to
  // when it is a module or a sink (`pickle`,
  // `pickle.loads`, `loads` bound by a from-import), or
  // null when it is neither. Used for alias bindings.
  resolveBindingTarget(node, state) {
    if (!node || typeof node !== 'object') return null;
    const chain = memberChain(node);
    if (!chain) return null;
    const resolved = resolveChain(chain, state.bindings);
    if (!resolved) return null;
    if (this.config.sinks[resolved]) return resolved;
    // A module name is a bare dotted name that is a
    // prefix of a sink, or a binding target itself.
    const first = resolved.split('.')[0];
    if (state.bindings.has(first) && resolved === state.bindings.get(first)) return resolved;
    if (Object.keys(this.config.sinks).some((sink) => sink.startsWith(`${resolved}.`))) return resolved;
    return null;
  }

  walkStatements(statements, state, depth) {
    for (const stmt of statements || []) {
      this.walkStatement(stmt, state, depth);
    }
  }

  walkStatement(node, state, depth) {
    if (!node || typeof node !== 'object') return;
    switch (node.type) {
      case 'FunctionDef':
        // Registered in the function table; analyzed on
        // demand (a call) or by the fallback pass.
        return;
      case 'Import':
      case 'ImportFrom':
        // Bindings are collected up front (module-level
        // and per-function); nothing to do at walk time.
        return;
      case 'Return': {
        if (node.value) {
          const taint = this.analyzeExpr(node.value, state, depth);
          if (taint.tainted) state.returnsTainted = true;
        }
        return;
      }
      case 'Assign': {
        const taint = this.analyzeExpr(node.value, state, depth);
        for (const target of node.targets) {
          this.bindTargets(target, { ...taint, node: node.value }, state);
        }
        return;
      }
      case 'AnnAssign': {
        if (node.value) {
          const taint = this.analyzeExpr(node.value, state, depth);
          this.bindTargets(node.target, { ...taint, node: node.value }, state);
        }
        if (node.annotation) this.analyzeExpr(node.annotation, state, depth);
        return;
      }
      case 'AugAssign': {
        const taint = this.analyzeExpr(node.value, state, depth);
        if (node.target.type === 'Name') {
          const current = state.env.get(node.target.id) || CLEAN;
          state.env.set(node.target.id, {
            tainted: current.tainted || taint.tainted,
            chain: current.tainted ? current.chain : chainWith(taint.chain, node.target.id),
          });
        } else {
          this.analyzeExpr(node.target, state, depth);
        }
        return;
      }
      case 'Expr':
        this.analyzeExpr(node.value, state, depth);
        return;
      case 'If': {
        this.analyzeExpr(node.test, state, depth);
        const consequent = this.cloneState(state);
        this.walkStatements(node.body, consequent, depth);
        const alternate = this.cloneState(state);
        this.walkStatements(node.orelse, alternate, depth);
        this.joinStates(state, [consequent, alternate]);
        return;
      }
      case 'For': {
        const iterTaint = this.analyzeExpr(node.iter, state, depth);
        this.bindTargets(node.target, { ...iterTaint, node: node.iter }, state);
        const body = this.cloneState(state);
        this.walkStatements(node.body, body, depth);
        const orelse = this.cloneState(state);
        this.walkStatements(node.orelse, orelse, depth);
        this.joinStates(state, [body, orelse]);
        return;
      }
      case 'While': {
        this.analyzeExpr(node.test, state, depth);
        const body = this.cloneState(state);
        this.walkStatements(node.body, body, depth);
        const orelse = this.cloneState(state);
        this.walkStatements(node.orelse, orelse, depth);
        this.joinStates(state, [body, orelse]);
        return;
      }
      case 'Try': {
        const body = this.cloneState(state);
        this.walkStatements(node.body, body, depth);
        const branches = [body];
        for (const handler of node.handlers || []) {
          const handlerState = this.cloneState(state);
          if (handler.name) {
            // An exception object is not tainted (it is
            // not attacker input in the modeled sources).
            handlerState.env.set(handler.name, CLEAN);
          }
          this.walkStatements(handler.body, handlerState, depth);
          branches.push(handlerState);
        }
        const orelse = this.cloneState(state);
        this.walkStatements(node.orelse, orelse, depth);
        branches.push(orelse);
        const finalbody = this.cloneState(state);
        this.walkStatements(node.finalbody, finalbody, depth);
        branches.push(finalbody);
        this.joinStates(state, branches);
        return;
      }
      case 'With': {
        for (const item of node.items || []) {
          const taint = this.analyzeExpr(item.context, state, depth);
          if (item.optionalVars) {
            this.bindTargets(item.optionalVars, { ...taint, node: item.context }, state);
          }
        }
        const body = this.cloneState(state);
        this.walkStatements(node.body, body, depth);
        this.joinStates(state, [body]);
        return;
      }
      case 'Assert':
        this.analyzeExpr(node.test, state, depth);
        if (node.msg) this.analyzeExpr(node.msg, state, depth);
        return;
      case 'Raise':
        if (node.exc) this.analyzeExpr(node.exc, state, depth);
        if (node.cause) this.analyzeExpr(node.cause, state, depth);
        return;
      case 'Delete': {
        const targets = node.targets.type === 'Tuple' ? node.targets.elts : [node.targets];
        for (const target of targets) {
          if (target && target.type === 'Name') state.env.delete(target.id);
          else if (target) this.analyzeExpr(target, state, depth);
        }
        return;
      }
      case 'Pass':
      case 'Break':
      case 'Continue':
      case 'Global':
      case 'Nonlocal':
        return;
      default:
        return;
    }
  }

  analyzeExpr(node, state, depth) {
    if (!node || typeof node !== 'object') return CLEAN;
    switch (node.type) {
      case 'Constant':
        return CLEAN;
      case 'Name': {
        const entry = state.env.get(node.id);
        if (entry && entry.tainted) return entry;
        // A bare name bound to `sys.argv` by a
        // from-import (`from sys import argv`).
        const bound = state.bindings.get(node.id);
        if (bound === 'sys.argv') return { tainted: true, chain: [node.id] };
        return CLEAN;
      }
      case 'Attribute':
      case 'Subscript': {
        // Source check first: `sys.argv[1]`,
        // `request.args['q']`, `flask.request.form`.
        const chain = memberChain(node);
        const resolved = resolveChain(chain, state.bindings);
        const source = sourceOfChain(resolved);
        if (source) return { tainted: true, chain: [source] };
        const objectTaint = this.analyzeExpr(node.value, state, depth);
        if (node.type === 'Subscript') {
          const sliceTaint = this.analyzeExpr(node.slice, state, depth);
          if (sliceTaint.tainted) return sliceTaint;
        }
        return objectTaint;
      }
      case 'Slice': {
        for (const part of [node.lower, node.upper, node.step]) {
          const taint = this.analyzeExpr(part, state, depth);
          if (taint.tainted) return taint;
        }
        return CLEAN;
      }
      case 'BinOp':
      case 'BoolOp': {
        const parts = node.type === 'BinOp' ? [node.left, node.right] : node.values;
        for (const part of parts) {
          const taint = this.analyzeExpr(part, state, depth);
          if (taint.tainted) return taint;
        }
        return CLEAN;
      }
      case 'UnaryOp':
        return this.analyzeExpr(node.operand, state, depth);
      case 'Compare': {
        const left = this.analyzeExpr(node.left, state, depth);
        if (left.tainted) return left;
        for (const comparator of node.comparators || []) {
          const taint = this.analyzeExpr(comparator, state, depth);
          if (taint.tainted) return taint;
        }
        return CLEAN;
      }
      case 'IfExp': {
        const test = this.analyzeExpr(node.test, state, depth);
        if (test.tainted) return test;
        const body = this.analyzeExpr(node.body, state, depth);
        if (body.tainted) return body;
        return this.analyzeExpr(node.orelse, state, depth);
      }
      case 'List':
      case 'Set':
      case 'Tuple': {
        for (const element of node.elts || []) {
          const taint = this.analyzeExpr(element, state, depth);
          if (taint.tainted) return taint;
        }
        return CLEAN;
      }
      case 'Dict': {
        for (let i = 0; i < (node.keys || []).length; i += 1) {
          const keyTaint = this.analyzeExpr(node.keys[i], state, depth);
          if (keyTaint.tainted) return keyTaint;
          const valueTaint = this.analyzeExpr(node.values[i], state, depth);
          if (valueTaint.tainted) return valueTaint;
        }
        return CLEAN;
      }
      case 'JoinedStr': {
        for (const part of node.values || []) {
          if (part.type !== 'expr') continue;
          const taint = this.analyzeExpr(part.node, state, depth);
          if (taint.tainted) return taint;
        }
        return CLEAN;
      }
      case 'Starred':
        return this.analyzeExpr(node.value, state, depth);
      case 'Call':
        return this.analyzeCall(node, state, depth);
      default:
        return CLEAN;
    }
  }

  // Analyze a call expression. Returns the taint of the
  // call's return value. Sink calls are reported as a
  // side effect (via addFinding).
  analyzeCall(node, state, depth) {
    const func = node.func;
    const chain = memberChain(func);
    const resolved = resolveChain(chain, state.bindings);
    // The receiver of a method call (`blob.strip()`):
    // its taint flows into the call's return value, and
    // nested sink calls inside it are real calls. (A
    // bare name has no receiver.)
    const receiverTaint = func.type === 'Attribute'
      ? this.analyzeExpr(func.value, state, depth)
      : CLEAN;

    // 1. Sink (the config's checkSink decides whether
    // this call names a sink; the hit carries the judged
    // argument index / keyword).
    const hit = this.config.checkSink(node, state);
    if (hit) {
      // A bare-name hit is an alias ONLY when the name is
      // bound to the sink (`from builtins import eval`,
      // `e = eval`) — the binding proves the call IS the
      // sink, so it reports with any argument. An
      // UNBOUND bare name that is itself a sink
      // (`eval(code)` with no binding — the builtin) is a
      // direct sink call: it reports only when its judged
      // argument is tainted, exactly like a member call.
      // This is the JavaScript engine's rule
      // (checkSinkCall: an alias is judged first, and an
      // unaliased bare sink falls through to the direct
      // path). It matters only for detectors whose sink
      // table holds bare names (`eval` / `exec`): the
      // pickle and command-execution tables hold no bare
      // names, so their bare-name hits always arrive
      // through a binding and their behavior is unchanged.
      const isAliased = func.type === 'Name' && state.bindings.has(func.id);
      // Analyze every argument (nested sink calls
      // inside arguments are real calls too).
      const argTaints = node.args.map((arg) => this.analyzeExpr(arg, state, depth));
      const keywordTaints = (node.keywords || []).map((kw) => ({
        arg: kw.arg,
        taint: this.analyzeExpr(kw.value, state, depth),
      }));
      // Per-sink options gate: a gate that returns true
      // makes the call clean (the `yaml.load` SafeLoader
      // gate, the `subprocess` shell=False gate).
      if (this.config.optionsGate && this.config.optionsGate(hit.sink, node, state)) {
        return CLEAN;
      }
      let judgedTaint = CLEAN;
      const judgedIndex = hit.argIndex || 0;
      if (node.args.length > judgedIndex) judgedTaint = argTaints[judgedIndex];
      else if (hit.keywords) {
        // A sink whose judged argument has several
        // keyword spellings (round 144: an LDAP filter
        // is `search_filter` in ldap3, `filterstr` in
        // python-ldap) — the first present one wins.
        const named = keywordTaints.find((kw) => hit.keywords.includes(kw.arg));
        if (named) judgedTaint = named.taint;
      } else if (hit.keyword) {
        const named = keywordTaints.find((kw) => kw.arg === hit.keyword);
        if (named) judgedTaint = named.taint;
      }
      if (judgedTaint.tainted || isAliased) {
        this.addFinding({
          sink: hit.sink,
          kind: isAliased ? 'aliased-call' : 'tainted-arg',
          line: node.line,
          column: node.column,
          chain: judgedTaint.chain,
          functionName: state.functionName,
        });
      }
      return judgedTaint;
    }

    // 2. Sanitizer (a call whose result cannot carry
    // attacker-controlled bytes into the sink).
    if (resolved && this.config.sanitizerCalls.has(resolved)) {
      for (const arg of node.args) this.analyzeExpr(arg, state, depth);
      for (const kw of node.keywords || []) this.analyzeExpr(kw.value, state, depth);
      return CLEAN;
    }
    if (func.type === 'Attribute' && this.config.sanitizerMethods.has(func.attr)) {
      for (const arg of node.args) this.analyzeExpr(arg, state, depth);
      for (const kw of node.keywords || []) this.analyzeExpr(kw.value, state, depth);
      return CLEAN;
    }

    // 3. Known user function (bare name only — methods
    // are not resolved through the call graph).
    if (func.type === 'Name' && this.functions.has(func.id)) {
      const callee = this.functions.get(func.id);
      const taintedParams = new Set();
      let firstTaintedChain = null;
      const paramNames = callee.params.map((p) => p.name);
      node.args.forEach((arg, index) => {
        const taint = this.analyzeExpr(arg, state, depth);
        if (taint.tainted) {
          if (!firstTaintedChain) firstTaintedChain = taint.chain;
          if (paramNames[index]) taintedParams.add(paramNames[index]);
          if (arg.type === 'Starred') {
            for (const param of callee.params) {
              if (param.kind === 'var_arg' || param.kind === 'var_kw') taintedParams.add(param.name);
            }
          }
        }
      });
      for (const kw of node.keywords || []) {
        const taint = this.analyzeExpr(kw.value, state, depth);
        if (taint.tainted) {
          if (!firstTaintedChain) firstTaintedChain = taint.chain;
          if (kw.arg) taintedParams.add(kw.arg);
          else {
            for (const param of callee.params) {
              if (param.kind === 'var_kw') taintedParams.add(param.name);
            }
          }
        }
      }
      const result = this.analyzeFunction(callee, taintedParams, depth + 1);
      if (result.returnsTainted) {
        return {
          tainted: true,
          chain: chainWith(firstTaintedChain || [], func.id),
        };
      }
      return CLEAN;
    }

    // 4. Source: `input()` (a user-defined `input` is
    // not distinguished — documented).
    if (func.type === 'Name' && func.id === 'input') {
      for (const arg of node.args) this.analyzeExpr(arg, state, depth);
      return { tainted: true, chain: ['input'] };
    }

    // 5. Source: `request.get_json()` / `get_data()`
    // (the attribute forms are caught by the Attribute
    // source check; a call on one is still a source).
    if (resolved && sourceOfChain(resolved)) {
      for (const arg of node.args) this.analyzeExpr(arg, state, depth);
      return { tainted: true, chain: ['request'] };
    }

    // 6. Unknown function: tainted when the receiver
    // or any argument is.
    let firstTainted = receiverTaint.tainted ? receiverTaint : null;
    for (const arg of node.args) {
      const taint = this.analyzeExpr(arg, state, depth);
      if (taint.tainted && !firstTainted) firstTainted = taint;
    }
    for (const kw of node.keywords || []) {
      const taint = this.analyzeExpr(kw.value, state, depth);
      if (taint.tainted && !firstTainted) firstTainted = taint;
    }
    return firstTainted || CLEAN;
  }
}

// --- entry point ---------------------------------------------------------

// Parse Python source and run the taint analysis with the
// given per-detector config. Returns the raw sink hits
// ({ sink, kind, line, column, chain, functionName }).
function analyzePython(source, config) {
  const program = parsePython(source);
  const analyzer = new PyTaintAnalyzer(program, config);
  return analyzer.analyze();
}

module.exports = {
  PyTaintAnalyzer,
  analyzePython,
  memberChain,
  resolveChain,
  sourceOfChain,
  sinkCheckerFromTable,
  methodSinkCheckerFromTable,
  REQUEST_ATTRS,
  MAX_CALL_DEPTH,
  MAX_CONTENT_CHARS,
  MAX_FINDINGS_PER_RECORD,
  findingIdFor,
};
