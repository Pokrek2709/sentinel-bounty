// Solidity oracle-staleness-underflow detector
// (round 207): flags a Chainlink feed timestamp
// (`updatedAt`, tuple element 3 of `latestRoundData()` /
// `getRoundData()`) subtracted from `block.timestamp`
// with no dominating check that the timestamp is not in
// the future. A feed round can carry a future
// `updatedAt` (a sequencer/clock skew, a misconfigured
// or mocked feed, a round published ahead of the chain
// clock), and the staleness subtraction
// `block.timestamp - updatedAt` then underflows and
// panics (0x11) under checked arithmetic, reverting
// every priced call until a round with a sane timestamp
// is published. The confirmed instance is Chainlink VRF
// v2.5 F4 (round-192 audit, local Foundry PoC):
// `VRFCoordinatorV2_5._getFeedData` computes
// `stalenessSeconds < block.timestamp - timestamp` with
// no future-timestamp guard, so a future-dated round
// bricks every LINK-paid fulfillment. F1/F2 (missing
// code check, round 205) and F3 (zero answer divisor,
// round 206) are sibling classes, not claimed here.
//
// The rule is a value-flow proof, per contract, with
// interprocedural summaries iterated to a fixpoint:
//
//   Source: tuple element 3 (`updatedAt`) of
//   `latestRoundData()` / `getRoundData()`. Taint
//   propagates through assignments, tuple
//   destructuring, casts, addition/subtraction of
//   constants (a shifted future timestamp is still in
//   the future), unknown-call arguments, function
//   returns (per return position), and function
//   parameters (a callee that subtracts a parameter
//   from `block.timestamp` records that fact in its
//   summary; a caller passing an unchecked feed
//   timestamp into that parameter is the finding, one
//   per subtraction site, naming the source function
//   and every unchecked caller). A multiplication or
//   division result is no longer a timestamp and drops
//   the taint; a subtraction result is a duration and
//   drops it too.
//
//   Sink: `now - updatedAt` where the minuend is
//   `block.timestamp` (or a value proven to carry it:
//   a local assigned from it, a cast of it, a helper
//   return of it, `block.timestamp` shifted by a
//   constant) and the subtrahend carries unchecked
//   feed-timestamp taint. A subtraction inside an
//   `unchecked` block does not panic and is not a
//   sink. The reverse shape (`updatedAt -
//   block.timestamp`) and plain durations
//   (`block.timestamp - startTime`, where `startTime`
//   is the contract's own stored timestamp) are not
//   findings: only a feed timestamp is tainted.
//
//   A dominating not-in-the-future check sanitizes the
//   value: `require(updatedAt <= block.timestamp)`,
//   `require(block.timestamp >= updatedAt)`, the
//   if-revert forms (`if (updatedAt > block.timestamp)
//   revert ...`), subtraction inside the branch where
//   the comparison holds, a short-circuit
//   `updatedAt <= block.timestamp && block.timestamp -
//   updatedAt <= maxAge`, a check inside the
//   feed-reading helper before it returns, a check in
//   the caller before the call, a check in the
//   subtracting callee on its parameter, an internal
//   bool helper (`require(isSane(updatedAt))` where the
//   helper returns `updatedAt <= block.timestamp`), or
//   an internal revert helper called as a statement.
//   A maximum-age check does NOT sanitize:
//   `if (block.timestamp > updatedAt + maxAge) revert`
//   passes a future timestamp, and a later subtraction
//   still underflows. `require(updatedAt != 0)` and
//   `require(updatedAt > 0)` do not sanitize either.
//   Branch environments are merged may-style, so a
//   check on one branch only keeps the unchecked taint
//   on the other path.
//
// CWE-191 (Integer Underflow): the staleness subtraction
// underflows on a future feed timestamp — the same CWE
// the corpus label carries. Severity medium: the priced
// path reverts while the feed is future-dated (a
// liveness failure with funds escrowed against pending
// requests), but no funds move to an attacker and
// recovery is a fresh sane round.
//
// This is a SEPARATE analysis path like the other
// Solidity detectors: it runs on the Solidity subset
// AST from sol-parser.js, NOT on the JavaScript taint
// engine. The only shared code is the finding-id
// helper (findingIdFor), the content / finding caps,
// the finding normalizer (normalizeRawFinding), and
// the expression renderer + call-name helper in
// sol-guards.js.
//
// NOT modeled (pinned by tests, see the doc): a feed
// timestamp stored in state and read back in another
// transaction; a check in a modifier body or a base
// contract/library outside the file; try/catch feed
// reads (the parser drops the `returns` bindings);
// cross-file helper summaries; a subtraction whose
// minuend and subtrahend are both parameters of the
// same function; an overloaded internal callee that
// cannot be resolved by name and arity. A finding here
// is a candidate for manual review — the same posture
// as every detector in this repo: a precise,
// evidence-backed signal, not a verdict.
'use strict';

const parseSolidity = require('./sol-parser.js');
const { SolParseError, scaledLiteralValue } = require('./sol-parser.js');
const {
  MAX_CONTENT_CHARS,
  MAX_FINDINGS_PER_RECORD,
  findingIdFor,
} = require('./taint-engine.js');
const { normalizeRawFinding } = require('./normalized-record.js');
const { renderExpression, callName } = require('./sol-guards.js');

const DETECTOR_NAME = 'solidity-oracle-staleness-underflow';
const SOL_LANGUAGES = new Set(['solidity', 'sol']);

// Feed reads whose updatedAt element is the taint
// source: the AggregatorV3 tuple (roundId, answer,
// startedAt, updatedAt, answeredInRound) at index 3.
const FEED_TUPLE_CALLS = new Set(['latestRoundData', 'getRoundData']);
const UPDATED_AT_INDEX = 3;

// Type-cast callees: uint256(x), int256(x), address(x).
const CAST_CALLEE = /^(u?int\d*|address|bool|bytes\d*|string)$/;

const COMPARISONS = new Set(['<', '>', '<=', '>=', '==', '!=']);

// --- taint ---------------------------------------------------------------
//
// A taint value: { feed: 0|1|2, origins: Set<function
// name>, params: Map<paramIndex, 1|2>, now: 0|1|2,
// nowParams: Map<paramIndex, 1|2> }. Feed state 2 is
// unchecked (may be a future timestamp), state 1 is
// checked (a dominating not-in-the-future guard was
// seen), 0/absent is clean. Now state 2 is exactly
// `block.timestamp`, state 1 may carry it (merged paths,
// constant-shifted), 0 is not now. Merging feed and
// parameter states takes the maximum (may analysis:
// unchecked on any path is unchecked); merging now
// takes the minimum certainty (exact on every path
// stays exact, anything else that may be now is 1).

function cleanTaint() {
  return {
    feed: 0, origins: new Set(), params: new Map(), now: 0, nowParams: new Map(),
  };
}

function feedTaint(originFunction) {
  const taint = cleanTaint();
  taint.feed = 2;
  if (originFunction) taint.origins.add(originFunction);
  return taint;
}

function nowTaint() {
  const taint = cleanTaint();
  taint.now = 2;
  return taint;
}

function cloneTaint(taint) {
  return {
    feed: taint.feed,
    origins: new Set(taint.origins),
    params: new Map(taint.params),
    now: taint.now,
    nowParams: new Map(taint.nowParams),
  };
}

function mergeNow(a, b) {
  if (a === b) return a;
  if (a === 0 || b === 0) return Math.max(a, b) === 2 ? 1 : Math.max(a, b);
  return 1;
}

function mergeTaintInto(target, source) {
  if (source.feed > target.feed) target.feed = source.feed;
  if (source.feed === 2) {
    for (const origin of source.origins) target.origins.add(origin);
  }
  for (const [index, state] of source.params) {
    if (state > (target.params.get(index) || 0)) target.params.set(index, state);
  }
  target.now = mergeNow(target.now, source.now);
  for (const [index, state] of source.nowParams) {
    if (state > (target.nowParams.get(index) || 0)) target.nowParams.set(index, state);
  }
  return target;
}

function mergeTaint(a, b) {
  return mergeTaintInto(cloneTaint(a), b);
}

// Downgrade every unchecked feed component to checked:
// a dominating not-in-the-future guard was seen.
function downgradeTaint(taint) {
  const out = cloneTaint(taint);
  if (out.feed === 2) out.feed = 1;
  for (const [index, state] of out.params) {
    if (state === 2) out.params.set(index, 1);
  }
  return out;
}

// A value that is no longer a timestamp (duration,
// product, quotient): feed taint drops, now drops.
function durationTaint() {
  return cleanTaint();
}

function taintSignature(taint) {
  const params = [...taint.params.entries()].sort((a, b) => a[0] - b[0])
    .map(([index, state]) => `${index}:${state}`).join(',');
  const nowParams = [...taint.nowParams.entries()].sort((a, b) => a[0] - b[0])
    .map(([index, state]) => `${index}:${state}`).join(',');
  return `${taint.feed}[${[...taint.origins].sort().join(',')}](${params})n${taint.now}(${nowParams})`;
}

// --- findings ------------------------------------------------------------

const IMPACT = 'A feed round carrying a future updatedAt — sequencer or clock skew, a misconfigured feed, a round published ahead of the chain clock — makes the staleness subtraction block.timestamp - updatedAt underflow and panic (0x11), so every priced call reverts until a round with a sane timestamp is published. Requests already paid for stay pending against a pricing path that cannot execute.';
const REMEDIATION = 'Reject a future feed timestamp before subtracting: require(updatedAt <= block.timestamp) in the feed-reading helper, or check the value in every caller / in the subtracting function before the subtraction. A maximum-age check alone does not exclude a future timestamp and is not a fix.';

function makeFinding(site) {
  const line = site.line;
  const column = site.column;
  const where = `line ${line}, column ${column}`;
  const sources = [...site.origins].sort();
  const callers = [...site.via].sort();
  const sourceText = sources.length > 0 ? sources.join(', ') : site.function;
  const chain = callers.length > 0 && !(callers.length === 1 && callers[0] === site.function)
    ? `, passed unchecked through ${callers.join(', ')}`
    : '';
  const notes = `feed updatedAt read in ${sourceText} reaches the staleness subtraction block.timestamp - ${site.subtrahendText} in ${site.function} (contract ${site.contract})${chain} with no dominating not-in-the-future check`;
  return {
    finding_id: findingIdFor(DETECTOR_NAME, `${site.contract}:${site.function}:${site.subtrahendText}`, line, column, 'oracle-staleness-underflow'),
    title: `Oracle timestamp subtracted from block.timestamp without a future check in ${site.function}`,
    vulnerability_type: 'oracle staleness subtraction underflow',
    description: `The Chainlink feed updatedAt read in ${sourceText} flows${chain} into the staleness subtraction block.timestamp - ${site.subtrahendText} in ${site.function} (contract ${site.contract}, subtraction at ${where}) with no dominating check that the timestamp is not in the future — a maximum-age check does not exclude one. A future-dated round underflows the subtraction and reverts every priced call.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'medium',
    cwe_id: 'CWE-191',
    steps_to_reproduce: [
      'Run `sentinel detect --detector solidity-oracle-staleness-underflow --input <record.json>` over the record carrying the Solidity source.',
      `Observe the finding for ${site.function} at ${where}.`,
      'Verify out of band whether the feed can actually publish a future updatedAt on a reachable path — a check in a base contract, a library, or a modifier outside this file makes the finding a false positive, and the detector cannot prove any of them statically.',
    ],
    proof_of_concept: `Matched feed updatedAt from ${sourceText} reaching staleness subtraction block.timestamp - ${site.subtrahendText} in ${site.function} at ${where} with no not-in-the-future check`,
    evidence: [{
      type: 'ast-expression',
      kind: 'oracle-staleness-underflow',
      function: site.function,
      sourceFunctions: sources,
      viaFunctions: callers,
      contract: site.contract,
      line,
      column,
      subtrahend: site.subtrahendText,
      notes,
    }],
    discovery_tool: DETECTOR_NAME,
  };
}

// --- guard recognition ---------------------------------------------------
//
// Which local variables does `condition` prove not in
// the future (<= block.timestamp) when it evaluates
// with the given polarity? Direct comparisons of an
// identifier (optionally shifted by a non-negative
// constant) against a now expression (`block.timestamp`
// itself or an identifier carrying exact-now taint in
// `env`), && conjunctions (true polarity), ||
// disjunctions (false polarity), negation, and internal
// bool-helper calls whose summary proves the argument
// not in the future.

function numericLiteral(node) {
  if (!node || node.type !== 'Literal' || node.kind !== 'number') return null;
  const scaled = scaledLiteralValue(node);
  return scaled === null ? null : scaled;
}

function isBlockTimestamp(node) {
  return !!node && node.type === 'MemberExpression' && !node.computed
    && node.object && node.object.type === 'Identifier' && node.object.name === 'block'
    && node.property && node.property.type === 'Identifier'
    && node.property.name === 'timestamp';
}

// Is this node an exact-now expression in `env`?
function isExactNow(node, env) {
  if (isBlockTimestamp(node)) return true;
  if (node && node.type === 'Identifier' && env) {
    const taint = env.get(node.name);
    return !!taint && taint.now === 2;
  }
  if (node && node.type === 'CallExpression' && node.callee
    && node.callee.type === 'Identifier' && CAST_CALLEE.test(node.callee.name)
    && (node.arguments || []).length === 1) {
    return isExactNow(node.arguments[0], env);
  }
  return false;
}

// The identifier a comparison side proves about, plus a
// constant shift: `updatedAt`, `updatedAt + 60` (shift
// >= 0 keeps the proof direction), or a cast of either.
function shiftedIdentifier(node) {
  if (!node) return null;
  if (node.type === 'Identifier') return { name: node.name, shift: 0n };
  if (node.type === 'CallExpression' && node.callee
    && node.callee.type === 'Identifier' && CAST_CALLEE.test(node.callee.name)
    && (node.arguments || []).length === 1) {
    return shiftedIdentifier(node.arguments[0]);
  }
  if (node.type === 'BinaryExpression' && (node.operator === '+' || node.operator === '-')) {
    const base = shiftedIdentifier(node.left);
    const constant = numericLiteral(node.right);
    if (base && constant !== null) {
      return {
        name: base.name,
        shift: base.shift + (node.operator === '+' ? constant : -constant),
      };
    }
  }
  return null;
}

// For `left <op> right` with one side a (shifted)
// identifier and the other an exact-now expression,
// does the comparison (assumed true) prove the
// identifier <= block.timestamp?
function comparisonProvesNotFuture(node, env) {
  if (!node || node.type !== 'BinaryExpression' || !COMPARISONS.has(node.operator)) return null;
  let side = null;
  let op = node.operator;
  if (isExactNow(node.right, env)) {
    side = shiftedIdentifier(node.left);
  } else if (isExactNow(node.left, env)) {
    side = shiftedIdentifier(node.right);
    op = { '<': '>', '>': '<', '<=': '>=', '>=': '<=', '==': '==', '!=': '!=' }[op];
  } else {
    return null;
  }
  if (!side) return null;
  // name + shift <op> block.timestamp, assumed true.
  // shift >= 0 with <= / < / == proves name <= now;
  // a negative shift proves nothing (name - 60 <= now
  // allows name up to now + 60).
  const proves = side.shift >= 0n && (op === '<=' || op === '<' || op === '==');
  return proves ? side.name : null;
}

// The same question for the comparison assumed FALSE:
// `updatedAt > block.timestamp` false proves
// updatedAt <= block.timestamp, and so on. Implemented
// by negating the operator.
function comparisonFalseProvesNotFuture(node, env) {
  if (!node || node.type !== 'BinaryExpression' || !COMPARISONS.has(node.operator)) return null;
  const negated = {
    '<': '>=', '>': '<=', '<=': '>', '>=': '<', '==': '!=', '!=': '==',
  }[node.operator];
  return comparisonProvesNotFuture({ ...node, operator: negated }, env);
}

function provenNotFutureVars(condition, polarity, ctx, env) {
  const proven = new Set();
  if (!condition || typeof condition !== 'object') return proven;
  if (condition.type === 'UnaryExpression' && condition.operator === '!') {
    return provenNotFutureVars(condition.argument, !polarity, ctx, env);
  }
  if (condition.type === 'BinaryExpression' && condition.operator === '&&' && polarity) {
    for (const name of provenNotFutureVars(condition.left, true, ctx, env)) proven.add(name);
    for (const name of provenNotFutureVars(condition.right, true, ctx, env)) proven.add(name);
    return proven;
  }
  if (condition.type === 'BinaryExpression' && condition.operator === '||' && !polarity) {
    for (const name of provenNotFutureVars(condition.left, false, ctx, env)) proven.add(name);
    for (const name of provenNotFutureVars(condition.right, false, ctx, env)) proven.add(name);
    return proven;
  }
  if (condition.type === 'CallExpression' && polarity) {
    // require(isSane(updatedAt)) — internal bool helper
    // whose summary proves that argument not future.
    const callee = ctx.resolveCall(condition);
    if (callee) {
      const summary = ctx.summaries.get(callee);
      if (summary) {
        for (const index of summary.boolCheckParams) {
          const arg = (condition.arguments || [])[index];
          if (arg && arg.type === 'Identifier') proven.add(arg.name);
        }
      }
    }
    return proven;
  }
  const name = polarity
    ? comparisonProvesNotFuture(condition, env)
    : comparisonFalseProvesNotFuture(condition, env);
  if (name) proven.add(name);
  return proven;
}

// --- per-function analysis ------------------------------------------------

function cloneEnv(env) {
  const out = new Map();
  for (const [name, taint] of env) out.set(name, cloneTaint(taint));
  return out;
}

function mergeEnvInto(target, source) {
  for (const [name, taint] of source) {
    if (target.has(name)) mergeTaintInto(target.get(name), taint);
    else target.set(name, cloneTaint(taint));
  }
  return target;
}

function sanitizeEnv(env, names) {
  for (const name of names) {
    if (env.has(name)) env.set(name, downgradeTaint(env.get(name)));
  }
}

// Does this statement list definitely exit (revert or
// return) on its last statement?
function definitelyExits(statements) {
  if (!statements || statements.length === 0) return false;
  const last = statements[statements.length - 1];
  if (last.type === 'RevertStatement' || last.type === 'ReturnStatement') return true;
  if (last.type === 'ExpressionStatement' && last.expression
    && last.expression.type === 'CallExpression'
    && callName(last.expression) === 'revert') return true;
  if (last.type === 'BlockStatement') return definitelyExits(last.body);
  return false;
}

function statementExits(statement) {
  if (!statement) return false;
  if (statement.type === 'BlockStatement') return definitelyExits(statement.body);
  return definitelyExits([statement]);
}

class FunctionAnalysis {
  constructor(ctx, contract, fn) {
    this.ctx = ctx;
    this.contract = contract;
    this.fn = fn;
    this.summary = ctx.summaries.get(fn);
    this.returnTaint = [];
    this.uncheckedDepth = 0;
  }

  siteKey(node) {
    return `${this.contract.name}|${this.fn.name}|${node.line}|${node.column}`;
  }

  renderSubtrahend(node) {
    if (node && node.type === 'CallExpression' && node.callee
      && node.callee.type === 'Identifier' && CAST_CALLEE.test(node.callee.name)
      && (node.arguments || []).length === 1) {
      return `${node.callee.name}(${renderExpression(node.arguments[0])})`;
    }
    return renderExpression(node);
  }

  // A staleness subtraction `minuend - subtrahend`:
  // feed taint in the subtrahend under a now minuend is
  // a finding at this site; parameter taint on either
  // side is recorded in the summary for callers. Inside
  // an unchecked block the subtraction wraps instead of
  // panicking, so it is not a sink.
  checkSubtraction(left, right, node, subtrahendNode) {
    if (this.uncheckedDepth > 0) return;
    const key = this.siteKey(node);
    const site = {
      contract: this.contract.name,
      function: this.fn.name,
      line: node.line,
      column: node.column,
      subtrahendText: this.renderSubtrahend(subtrahendNode),
    };
    if (left.now >= 1 && right.feed === 2) {
      this.ctx.recordFinding(key, {
        ...site,
        origins: new Set(right.origins),
        via: new Set([this.fn.name]),
      });
    }
    if (left.now >= 1) {
      for (const [index, state] of right.params) {
        if (state !== 2) continue;
        if (!this.summary.subtractsParamFromNow.has(index)) {
          this.summary.subtractsParamFromNow.set(index, new Map());
        }
        this.summary.subtractsParamFromNow.get(index).set(key, site);
      }
    }
    if (right.feed === 2) {
      for (const [index, state] of left.nowParams) {
        if (state < 1) continue;
        if (!this.summary.subtractsFeedTsFromParam.has(index)) {
          this.summary.subtractsFeedTsFromParam.set(index, new Map());
        }
        this.summary.subtractsFeedTsFromParam.get(index).set(key, {
          ...site,
          origins: new Set(right.origins),
        });
      }
    }
  }

  // Evaluate an expression's taint. Returns a taint, or
  // { tuple: [taint, ...] } for tuple-valued calls.
  evalExpr(node, env) {
    if (!node || typeof node !== 'object') return cleanTaint();
    switch (node.type) {
      case 'Literal':
        return cleanTaint();
      case 'Identifier': {
        const taint = env.get(node.name);
        return taint ? cloneTaint(taint) : cleanTaint();
      }
      case 'MemberExpression': {
        if (isBlockTimestamp(node)) return nowTaint();
        // A member read is not the timestamp value itself
        // (struct fields of locals are not modeled), but
        // evaluate the object for nested subtraction sites.
        this.evalExpr(node.object, env);
        if (node.computed) this.evalExpr(node.property, env);
        return cleanTaint();
      }
      case 'TupleExpression': {
        return {
          tuple: (node.elements || []).map(
            (element) => (element ? this.asTaint(this.evalExpr(element, env)) : cleanTaint()),
          ),
        };
      }
      case 'UnaryExpression': {
        const inner = this.asTaint(this.evalExpr(node.argument, env));
        return node.operator === '!' ? cleanTaint() : inner;
      }
      case 'UpdateExpression': {
        return this.asTaint(this.evalExpr(node.argument, env));
      }
      case 'ConditionalExpression': {
        this.evalExpr(node.test, env);
        const consequentEnv = cloneEnv(env);
        sanitizeEnv(consequentEnv, provenNotFutureVars(node.test, true, this.ctx, env));
        const alternateEnv = cloneEnv(env);
        sanitizeEnv(alternateEnv, provenNotFutureVars(node.test, false, this.ctx, env));
        return mergeTaint(
          this.asTaint(this.evalExpr(node.consequent, consequentEnv)),
          this.asTaint(this.evalExpr(node.alternate, alternateEnv)),
        );
      }
      case 'BinaryExpression':
        return this.evalBinary(node, env);
      case 'AssignmentExpression':
        return this.evalAssignment(node, env);
      case 'CallExpression':
        return this.evalCall(node, env);
      default: {
        // Generic: evaluate child expressions for nested
        // sites; the value itself is clean.
        for (const value of Object.values(node)) {
          if (Array.isArray(value)) {
            for (const item of value) {
              if (item && typeof item === 'object' && item.type) this.evalExpr(item, env);
            }
          } else if (value && typeof value === 'object' && value.type) {
            this.evalExpr(value, env);
          }
        }
        return cleanTaint();
      }
    }
  }

  asTaint(value) {
    if (value && value.tuple) {
      // A tuple used as a scalar is not valid Solidity;
      // merge defensively.
      const merged = cleanTaint();
      for (const element of value.tuple) mergeTaintInto(merged, element);
      return merged;
    }
    return value || cleanTaint();
  }

  evalBinary(node, env) {
    const op = node.operator;
    if (op === '&&' || op === '||') {
      // Short-circuit: the right side evaluates only
      // when the left side's polarity is known, so a
      // guard on the left sanitizes a subtraction on
      // the right (`updatedAt <= block.timestamp &&
      // block.timestamp - updatedAt <= maxAge`).
      this.evalExpr(node.left, env);
      const rightEnv = cloneEnv(env);
      sanitizeEnv(rightEnv,
        provenNotFutureVars(node.left, op === '&&', this.ctx, env));
      this.evalExpr(node.right, rightEnv);
      return cleanTaint();
    }
    if (COMPARISONS.has(op)) {
      this.evalExpr(node.left, env);
      this.evalExpr(node.right, env);
      return cleanTaint();
    }
    const left = this.asTaint(this.evalExpr(node.left, env));
    const right = this.asTaint(this.evalExpr(node.right, env));
    if (op === '-') {
      this.checkSubtraction(left, right, node, node.right);
      // The result is a duration, not a timestamp. A
      // constant-shifted now (`block.timestamp - 60`)
      // still carries approximate-now taint.
      const rightConst = numericLiteral(node.right);
      if (left.now > 0 && rightConst !== null && right.feed === 0) {
        const out = cleanTaint();
        out.now = rightConst === 0n ? left.now : 1;
        for (const [index, state] of left.nowParams) out.nowParams.set(index, state);
        return out;
      }
      return durationTaint();
    }
    if (op === '+') {
      // A shifted feed timestamp is still a feed
      // timestamp; a shifted now is approximate now.
      const merged = mergeTaint(left, right);
      const leftConst = numericLiteral(node.left);
      const rightConst = numericLiteral(node.right);
      if (merged.now === 2
        && !((leftConst === 0n) || (rightConst === 0n))) {
        merged.now = 1;
      }
      return merged;
    }
    // Multiplication, division, modulo, exponent: the
    // result is no longer a timestamp.
    return durationTaint();
  }

  evalAssignment(node, env) {
    const value = this.evalExpr(node.right, env);
    if (node.operator !== '=') {
      const right = this.asTaint(value);
      if (node.left && node.left.type === 'Identifier') {
        const current = env.get(node.left.name) || cleanTaint();
        if (node.operator === '-=') {
          this.checkSubtraction(current, right, node, node.right);
          const merged = durationTaint();
          env.set(node.left.name, merged);
          return cloneTaint(merged);
        }
        const merged = node.operator === '+='
          ? mergeTaint(current, right)
          : durationTaint();
        env.set(node.left.name, merged);
        return cloneTaint(merged);
      }
      return right;
    }
    if (node.left && node.left.type === 'TupleExpression') {
      const elements = value && value.tuple ? value.tuple : [];
      (node.left.elements || []).forEach((element, index) => {
        if (element && element.type === 'Identifier') {
          env.set(element.name, elements[index] ? cloneTaint(elements[index]) : cleanTaint());
        }
      });
      return value;
    }
    if (node.left && node.left.type === 'Identifier') {
      const taint = this.asTaint(value);
      env.set(node.left.name, cloneTaint(taint));
      return taint;
    }
    // Member/index write: state storage is not modeled.
    if (node.left) this.evalExpr(node.left, env);
    return this.asTaint(value);
  }

  evalCall(node, env) {
    const name = callName(node);
    const args = node.arguments || [];

    if (name && FEED_TUPLE_CALLS.has(name)) {
      for (const arg of args) this.evalExpr(arg, env);
      const tuple = [cleanTaint(), cleanTaint(), cleanTaint(), cleanTaint(), cleanTaint()];
      tuple[UPDATED_AT_INDEX] = feedTaint(this.fn.name);
      return { tuple };
    }
    if (node.callee && node.callee.type === 'Identifier' && CAST_CALLEE.test(node.callee.name)) {
      let merged = cleanTaint();
      for (const arg of args) merged = mergeTaint(merged, this.asTaint(this.evalExpr(arg, env)));
      return merged;
    }
    if (name === 'require' || name === 'assert' || name === 'revert') {
      for (const arg of args) this.evalExpr(arg, env);
      return cleanTaint();
    }

    const callee = this.ctx.resolveCall(node);
    const argTaints = args.map((arg) => this.asTaint(this.evalExpr(arg, env)));
    if (node.callee && node.callee.type === 'MemberExpression') {
      this.evalExpr(node.callee.object, env);
    }
    const summary = callee ? this.ctx.summaries.get(callee) : null;
    if (!callee || !summary) {
      // Unknown call (including a same-file callee in
      // another contract, which has no summary in this
      // contract's analysis — r214 Circle module files):
      // the result may carry an argument's value
      // (SafeCast.toUint256(updatedAt) and friends),
      // but exact-now certainty does not survive it.
      let merged = cleanTaint();
      for (const taint of argTaints) merged = mergeTaint(merged, taint);
      if (merged.now === 2) merged.now = 1;
      return merged;
    }

    // Passing an unchecked feed timestamp into a
    // parameter the callee subtracts from
    // block.timestamp: feed taint is a finding at the
    // callee's subtraction site; parameter taint extends
    // this function's summary.
    for (const [index, sites] of summary.subtractsParamFromNow) {
      const argTaint = argTaints[index];
      if (!argTaint) continue;
      for (const [key, site] of sites) {
        if (argTaint.feed === 2) {
          this.ctx.recordFinding(key, {
            ...site,
            origins: new Set(argTaint.origins),
            via: new Set([this.fn.name]),
          });
        }
        for (const [paramIndex, state] of argTaint.params) {
          if (state !== 2) continue;
          if (!this.summary.subtractsParamFromNow.has(paramIndex)) {
            this.summary.subtractsParamFromNow.set(paramIndex, new Map());
          }
          this.summary.subtractsParamFromNow.get(paramIndex).set(key, site);
        }
      }
    }
    // Passing block.timestamp into a parameter the
    // callee subtracts an unchecked feed timestamp
    // from: a finding at the callee's site, with the
    // callee's feed origin.
    for (const [index, sites] of summary.subtractsFeedTsFromParam) {
      const argTaint = argTaints[index];
      if (!argTaint) continue;
      for (const [key, site] of sites) {
        if (argTaint.now >= 1) {
          this.ctx.recordFinding(key, {
            ...site,
            origins: new Set(site.origins),
            via: new Set([this.fn.name]),
          });
        }
        for (const [paramIndex, state] of argTaint.nowParams) {
          if (state < 1) continue;
          if (!this.summary.subtractsFeedTsFromParam.has(paramIndex)) {
            this.summary.subtractsFeedTsFromParam.set(paramIndex, new Map());
          }
          this.summary.subtractsFeedTsFromParam.get(paramIndex).set(key, site);
        }
      }
    }
    // Return taint: the callee's own feed/now taint
    // stands; a parameter flowing to the return
    // contributes the minimum of the summary state and
    // the argument state (either side checked means
    // checked; either side not-now means not-now).
    const mapped = summary.returnTaint.map((returnTaint) => {
      const out = cleanTaint();
      out.feed = returnTaint.feed;
      if (returnTaint.feed === 2) {
        for (const origin of returnTaint.origins) out.origins.add(origin);
      }
      out.now = returnTaint.now;
      for (const [index, state] of returnTaint.params) {
        const argTaint = argTaints[index];
        if (!argTaint) continue;
        const feedContribution = Math.min(state, argTaint.feed);
        if (feedContribution > out.feed) out.feed = feedContribution;
        if (feedContribution === 2) {
          for (const origin of argTaint.origins) out.origins.add(origin);
        }
        for (const [paramIndex, paramState] of argTaint.params) {
          const contribution = Math.min(state, paramState);
          if (contribution > (out.params.get(paramIndex) || 0)) {
            out.params.set(paramIndex, contribution);
          }
        }
      }
      for (const [index, state] of returnTaint.nowParams) {
        const argTaint = argTaints[index];
        if (!argTaint) continue;
        const nowContribution = Math.min(state, argTaint.now);
        if (nowContribution > 0) out.now = mergeNow(out.now, nowContribution);
        for (const [paramIndex, paramState] of argTaint.nowParams) {
          const contribution = Math.min(state, paramState);
          if (contribution > (out.nowParams.get(paramIndex) || 0)) {
            out.nowParams.set(paramIndex, contribution);
          }
        }
      }
      return out;
    });
    if (mapped.length === 1) return mapped[0];
    if (mapped.length === 0) return cleanTaint();
    return { tuple: mapped };
  }

  recordReturn(taints) {
    taints.forEach((taint, index) => {
      if (!this.returnTaint[index]) this.returnTaint[index] = cleanTaint();
      mergeTaintInto(this.returnTaint[index], taint);
    });
  }

  namedReturnTaints(env) {
    return (this.fn.returnParams || []).map((param) => {
      if (param && param.name && env.has(param.name)) return cloneTaint(env.get(param.name));
      return cleanTaint();
    });
  }

  processStatements(statements, env) {
    // An UncheckedBlock body is a BlockStatement node, not
    // an array (round 209: the side-entrance corpus file
    // crashed both oracle detectors on that shape).
    const list = Array.isArray(statements)
      ? statements
      : (statements && Array.isArray(statements.body) ? statements.body : []);
    for (const statement of list) {
      this.processStatement(statement, env);
    }
  }

  processStatement(statement, env) {
    if (!statement || typeof statement !== 'object') return;
    switch (statement.type) {
      case 'BlockStatement':
        this.processStatements(statement.body, env);
        return;
      case 'UncheckedBlock': {
        this.uncheckedDepth += 1;
        this.processStatements(statement.body, env);
        this.uncheckedDepth -= 1;
        return;
      }
      case 'VariableDeclarationStatement': {
        if (statement.initialValue) {
          const value = this.evalExpr(statement.initialValue, env);
          const elements = value && value.tuple ? value.tuple : null;
          (statement.declarations || []).forEach((declaration, index) => {
            if (declaration && declaration.name) {
              const taint = elements
                ? (elements[index] || cleanTaint())
                : this.asTaint(value);
              env.set(declaration.name, cloneTaint(taint));
            }
          });
        } else {
          for (const declaration of statement.declarations || []) {
            if (!declaration || !declaration.name) continue;
            if (declaration.initialValue) {
              env.set(declaration.name,
                cloneTaint(this.asTaint(this.evalExpr(declaration.initialValue, env))));
            } else if (!env.has(declaration.name)) {
              env.set(declaration.name, cleanTaint());
            }
          }
        }
        return;
      }
      case 'ExpressionStatement': {
        const expr = statement.expression;
        if (expr && expr.type === 'CallExpression') {
          const name = callName(expr);
          if (name === 'require' || name === 'assert') {
            const condition = (expr.arguments || [])[0];
            for (const arg of expr.arguments || []) this.evalExpr(arg, env);
            if (condition) {
              sanitizeEnv(env, provenNotFutureVars(condition, true, this.ctx, env));
            }
            return;
          }
          const callee = this.ctx.resolveCall(expr);
          if (callee) {
            const summary = this.ctx.summaries.get(callee);
            this.evalExpr(expr, env);
            if (summary) {
              for (const index of summary.revertCheckParams) {
                const arg = (expr.arguments || [])[index];
                if (arg && arg.type === 'Identifier') sanitizeEnv(env, [arg.name]);
              }
            }
            return;
          }
        }
        this.evalExpr(expr, env);
        return;
      }
      case 'IfStatement': {
        this.evalExpr(statement.test, env);
        const consequentEnv = cloneEnv(env);
        sanitizeEnv(consequentEnv, provenNotFutureVars(statement.test, true, this.ctx, env));
        this.processStatement(statement.consequent, consequentEnv);
        const alternateEnv = cloneEnv(env);
        sanitizeEnv(alternateEnv, provenNotFutureVars(statement.test, false, this.ctx, env));
        if (statement.alternate) this.processStatement(statement.alternate, alternateEnv);
        const consequentExits = statementExits(statement.consequent);
        const alternateExits = statement.alternate
          ? statementExits(statement.alternate)
          : false;
        // Replace env with the merge of the paths that
        // can fall through.
        const merged = new Map();
        if (!consequentExits) mergeEnvInto(merged, consequentEnv);
        if (!alternateExits) mergeEnvInto(merged, alternateEnv);
        if (consequentExits && alternateExits) mergeEnvInto(merged, env);
        env.clear();
        mergeEnvInto(env, merged);
        return;
      }
      case 'ForStatement': {
        if (statement.init) this.processStatement(statement.init, env);
        this.processLoop(statement, env, () => {
          if (statement.test) this.evalExpr(statement.test, env);
          this.processStatement(statement.body, env);
          if (statement.update) this.evalExpr(statement.update, env);
        });
        return;
      }
      case 'WhileStatement':
      case 'DoWhileStatement': {
        this.processLoop(statement, env, () => {
          if (statement.test) this.evalExpr(statement.test, env);
          this.processStatement(statement.body, env);
        });
        return;
      }
      case 'TryStatement': {
        // The parser drops the returns bindings and catch
        // clauses; the try body is processed may-style.
        this.evalExpr(statement.expression, env);
        const tryEnv = cloneEnv(env);
        this.processStatement(statement.body, tryEnv);
        mergeEnvInto(env, tryEnv);
        return;
      }
      case 'ReturnStatement': {
        if (statement.argument) {
          const value = this.evalExpr(statement.argument, env);
          if (value && value.tuple) this.recordReturn(value.tuple);
          else this.recordReturn([this.asTaint(value)]);
        } else {
          this.recordReturn(this.namedReturnTaints(env));
        }
        return;
      }
      case 'RevertStatement':
        if (statement.argument) this.evalExpr(statement.argument, env);
        return;
      case 'EmitStatement':
        if (statement.call) this.evalExpr(statement.call, env);
        return;
      default:
        return;
    }
  }

  // Loops: run the body twice over a may-merged
  // environment so a subtraction before a guard is
  // still seen unchecked on the second iteration.
  processLoop(statement, env, runBody) {
    const before = cloneEnv(env);
    runBody();
    const afterFirst = cloneEnv(env);
    env.clear();
    mergeEnvInto(env, before);
    mergeEnvInto(env, afterFirst);
    runBody();
    const afterSecond = cloneEnv(env);
    env.clear();
    mergeEnvInto(env, before);
    mergeEnvInto(env, afterSecond);
  }

  run() {
    const env = new Map();
    (this.fn.params || []).forEach((param, index) => {
      if (param && param.name) {
        const taint = cleanTaint();
        taint.params.set(index, 2);
        taint.nowParams.set(index, 2);
        env.set(param.name, taint);
      }
    });
    for (const param of this.fn.returnParams || []) {
      if (param && param.name && !env.has(param.name)) {
        env.set(param.name, cleanTaint());
      }
    }
    this.processStatements(this.fn.body ? this.fn.body.body : [], env);
    // Fallthrough return of named return parameters.
    if ((this.fn.returnParams || []).some((param) => param && param.name)) {
      this.recordReturn(this.namedReturnTaints(env));
    }
    // Merge into the summary (monotonic across fixpoint
    // iterations).
    this.returnTaint.forEach((taint, index) => {
      if (!this.summary.returnTaint[index]) this.summary.returnTaint[index] = cleanTaint();
      mergeTaintInto(this.summary.returnTaint[index], taint);
    });
  }
}

// --- helper-check summaries ----------------------------------------------
//
// boolCheckParams: the function returns a bool proving
// the parameter not in the future (`return updatedAt <=
// block.timestamp;`, or the if-return-false /
// return-true shape).
// revertCheckParams: a top-level guard reverts unless
// the parameter is not in the future
// (`require(updatedAt <= block.timestamp);` or
// `if (updatedAt > block.timestamp) revert ...;` as a
// top-level statement).

function isLiteralBool(node, value) {
  return !!node && node.type === 'Literal' && node.kind === 'bool'
    && String(node.value) === String(value);
}

function computeCheckSummaries(fn, summary) {
  const params = fn.params || [];
  const statements = fn.body ? fn.body.body || [] : [];
  const paramIndexByName = new Map();
  params.forEach((param, index) => {
    if (param && param.name) paramIndexByName.set(param.name, index);
  });
  const provenParam = (condition, polarity) => {
    const names = provenNotFutureVars(condition, polarity,
      { resolveCall: () => null, summaries: new Map() }, new Map());
    const indices = [];
    for (const name of names) {
      if (paramIndexByName.has(name)) indices.push(paramIndexByName.get(name));
    }
    return indices;
  };

  for (const statement of statements) {
    if (statement.type === 'ExpressionStatement'
      && statement.expression
      && statement.expression.type === 'CallExpression'
      && (callName(statement.expression) === 'require'
        || callName(statement.expression) === 'assert')) {
      const condition = (statement.expression.arguments || [])[0];
      if (condition) {
        for (const index of provenParam(condition, true)) {
          summary.revertCheckParams.add(index);
        }
      }
    }
    if (statement.type === 'IfStatement' && statementExits(statement.consequent)
      && !statement.alternate) {
      for (const index of provenParam(statement.test, false)) {
        summary.revertCheckParams.add(index);
      }
    }
  }

  const returns = statements.filter((statement) => statement.type === 'ReturnStatement');
  if (returns.length === 1 && returns[0].argument) {
    for (const index of provenParam(returns[0].argument, true)) {
      summary.boolCheckParams.add(index);
    }
  }
  // if (updatedAt > block.timestamp) return false;
  // return true;
  if (statements.length === 2
    && statements[0].type === 'IfStatement'
    && !statements[0].alternate
    && statements[1].type === 'ReturnStatement'
    && isLiteralBool(statements[1].argument, true)) {
    const consequent = statements[0].consequent;
    const inner = consequent && consequent.type === 'BlockStatement'
      ? consequent.body : [consequent];
    if (inner.length === 1 && inner[0].type === 'ReturnStatement'
      && isLiteralBool(inner[0].argument, false)) {
      for (const index of provenParam(statements[0].test, false)) {
        summary.boolCheckParams.add(index);
      }
    }
  }
}

// --- contract analysis ----------------------------------------------------

function summarySignature(summary) {
  const returns = summary.returnTaint.map(taintSignature).join(';');
  const subtracts = [...summary.subtractsParamFromNow.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([index, sites]) => `${index}:[${[...sites.keys()].sort().join(',')}]`)
    .join(';');
  const fromParam = [...summary.subtractsFeedTsFromParam.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([index, sites]) => `${index}:[${[...sites.keys()].sort().join(',')}]`)
    .join(';');
  return `${returns}|${subtracts}|${fromParam}`;
}

function analyzeContract(contract, allFunctions) {
  const functions = (contract.functions || []).filter((fn) => fn.body);
  const summaries = new Map();
  for (const fn of functions) {
    const summary = {
      returnTaint: [],
      subtractsParamFromNow: new Map(),
      subtractsFeedTsFromParam: new Map(),
      boolCheckParams: new Set(),
      revertCheckParams: new Set(),
    };
    computeCheckSummaries(fn, summary);
    summaries.set(fn, summary);
  }

  const resolveCall = (call) => {
    const name = callName(call);
    if (!name) return null;
    if (FEED_TUPLE_CALLS.has(name) || CAST_CALLEE.test(name)
      || name === 'require' || name === 'assert' || name === 'revert') {
      return null;
    }
    const arity = (call.arguments || []).length;
    let candidates = functions.filter((fn) => fn.name === name);
    if (candidates.length === 0) {
      candidates = allFunctions.filter((fn) => fn.name === name && fn.body);
    }
    if (candidates.length > 1) {
      const byArity = candidates.filter((fn) => (fn.params || []).length === arity);
      if (byArity.length > 0) candidates = byArity;
    }
    return candidates.length === 1 ? candidates[0] : null;
  };

  let findings = new Map();
  for (let iteration = 0; iteration < 12; iteration += 1) {
    findings = new Map();
    const ctx = {
      summaries,
      resolveCall,
      recordFinding(key, site) {
        if (!findings.has(key)) {
          findings.set(key, { ...site, origins: new Set(), via: new Set() });
        }
        const existing = findings.get(key);
        for (const origin of site.origins) existing.origins.add(origin);
        for (const via of site.via) existing.via.add(via);
      },
    };
    const before = functions.map((fn) => summarySignature(summaries.get(fn))).join('\n');
    for (const fn of functions) {
      new FunctionAnalysis(ctx, contract, fn).run();
    }
    const after = functions.map((fn) => summarySignature(summaries.get(fn))).join('\n');
    if (before === after) break;
  }
  return [...findings.values()].map(makeFinding);
}

function analyzeSolidity(source) {
  const program = parseSolidity(source);
  const contracts = program.body.filter((node) => node.type === 'ContractDefinition');
  const allFunctions = [];
  for (const contract of contracts) {
    for (const fn of contract.functions || []) allFunctions.push(fn);
  }
  const findings = [];
  for (const contract of contracts) {
    findings.push(...analyzeContract(contract, allFunctions));
  }
  findings.sort((a, b) => {
    const lineA = a.evidence[0].line;
    const lineB = b.evidence[0].line;
    if (lineA !== lineB) return lineA - lineB;
    return a.evidence[0].column - b.evidence[0].column;
  });
  return findings;
}

// Scan one content record into raw findings. Throws on a
// record that cannot be scanned; the caller counts those
// in `skipped`. Returns { rawFindings, truncated }.
//
// This envelope follows the reentrancy / access-control /
// oracle-zero-answer pattern (batch / single, content
// cap, finding cap, ids from the record, normalization
// through normalizeRawFinding) but it is its OWN
// function: those envelopes are specific to their
// detectors' analyses, and this detector's scanRecord
// parses Solidity and runs the staleness-underflow
// analysis instead.
function scanRecord(record) {
  if (typeof record.content !== 'string' || record.content.trim() === '') {
    throw new Error(`${DETECTOR_NAME}: record has no non-empty string "content" to scan.`);
  }
  if (record.content.length > MAX_CONTENT_CHARS) {
    throw new Error(`${DETECTOR_NAME}: content exceeds the ${MAX_CONTENT_CHARS} character limit.`);
  }
  if (record.language !== undefined && record.language !== null) {
    if (typeof record.language !== 'string' || !SOL_LANGUAGES.has(record.language.toLowerCase())) {
      throw new Error(`${DETECTOR_NAME}: record language is "${String(record.language)}", not Solidity.`);
    }
  }
  let rawFindings;
  try {
    rawFindings = analyzeSolidity(record.content);
  } catch (error) {
    if (error instanceof SolParseError) {
      throw new Error(`${DETECTOR_NAME}: failed to parse content as Solidity: ${error.message}`);
    }
    throw error;
  }
  const truncated = Math.max(0, rawFindings.length - MAX_FINDINGS_PER_RECORD);
  const kept = rawFindings.slice(0, MAX_FINDINGS_PER_RECORD);

  // Ids come from the record itself (else from `defaults`
  // at normalization); a detector never invents them.
  for (const raw of kept) {
    if (typeof record.session_id === 'string' && record.session_id.trim() !== '') raw.session_id = record.session_id;
    if (typeof record.target_id === 'string' && record.target_id.trim() !== '') raw.target_id = record.target_id;
    if (typeof record.asset_id === 'string' && record.asset_id.trim() !== '') raw.asset_id = record.asset_id;
  }
  return { rawFindings: kept, truncated };
}

// Build the detector envelope for this detector:
// detector(input, defaults) -> { findings, skipped,
// errors }. A batch record `{ tool, results: [...] }`
// scans each result with the batch tool forced as
// discovery_tool (the stub convention); any other object
// is treated as a single content record. A non-object
// input throws DETECTOR_INVALID_INPUT. Bad records are
// counted in `skipped`, never thrown.
function solidityOracleStalenessUnderflowDetector(input, defaults) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new Error('DETECTOR_INVALID_INPUT: detector input must be an object (a content record or a { tool, results } batch).');
  }
  let records;
  let tool;
  if (Array.isArray(input.results)) {
    if (input.tool !== undefined && input.tool !== null && (typeof input.tool !== 'string' || input.tool.trim() === '')) {
      throw new Error('DETECTOR_INVALID_INPUT: batch tool must be a non-empty string when present.');
    }
    records = input.results;
    tool = typeof input.tool === 'string' && input.tool.trim() !== '' ? input.tool : undefined;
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
      const { rawFindings, truncated } = scanRecord(record);
      for (const raw of rawFindings) {
        if (tool) raw.discovery_tool = tool;
        findings.push(normalizeRawFinding(raw, defaults));
      }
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

module.exports = solidityOracleStalenessUnderflowDetector;
module.exports.solidityOracleStalenessUnderflowDetector = solidityOracleStalenessUnderflowDetector;
module.exports.analyzeSolidity = analyzeSolidity;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
