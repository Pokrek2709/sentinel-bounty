// Solidity oracle-zero-answer detector (round 206):
// flags a Chainlink feed answer that reaches a divisor
// (`x / answer`, `x % answer`, `Math.mulDiv(a, b,
// answer)`) with no dominating check that excludes
// zero. A feed round can legitimately carry answer 0
// (a depegged or halted feed, a fallback accepted at
// configuration time), and the division then panics
// with division-by-zero (0x12), reverting every priced
// call until a nonzero round is published. The
// confirmed instance is Chainlink VRF v2.5 F3
// (round-192 audit, local Foundry PoC):
// `VRFV2PlusWrapper._getFeedData` requires only
// `weiPerUnitLink >= 0`, so a zero LINK/Native answer
// flows through `calculateRequestPrice` /
// `estimateRequestPrice` / `onTokenTransfer` into
// `_calculateRequestPrice`, which divides by
// `uint256(_weiPerUnitLink)` and panics. The sibling
// coordinator is the negative control in the same
// corpus: `_calculatePaymentAmountLink` reverts on
// `weiPerUnitLink <= 0` before dividing, and stays
// silent. F4 (future feed timestamp underflowing the
// staleness subtraction) is a different class and is
// NOT claimed here.
//
// The rule is a value-flow proof, per contract, with
// interprocedural summaries iterated to a fixpoint:
//
//   Sources: tuple element 1 of `latestRoundData()` /
//   `getRoundData()` and the scalar `latestAnswer()`.
//   Taint propagates through assignments, tuple
//   destructuring, casts, multiplication, unknown-call
//   arguments, function returns (per return position),
//   and function parameters (a callee that divides by
//   a parameter records that fact in its summary; a
//   caller passing an unchecked feed answer into that
//   parameter is the finding, one per division site,
//   naming the source function and every unchecked
//   caller). Addition/subtraction of a nonzero literal
//   downgrades the taint (zero answer no longer makes
//   the value zero); a division result carries only
//   the numerator's taint.
//
//   A dominating zero-excluding check sanitizes the
//   value: `require(answer > 0)`, `require(answer !=
//   0)`, `require(answer >= 1)`, the if-revert forms
//   (`if (answer <= 0) revert ...`), a check inside
//   the feed-reading helper before it returns, a check
//   in the caller before the call, a check in the
//   dividing callee on its parameter, an internal
//   bool helper (`require(isValid(answer))` where the
//   helper returns `answer > 0`-shaped proof), or an
//   internal revert helper called as a statement
//   (`_check(answer);`). A check that does NOT exclude
//   zero does not sanitize: `require(answer >= 0)` is
//   exactly the F3 flaw. A check that does not dominate
//   the division (after it, or on one branch only)
//   does not sanitize either — branch environments are
//   merged may-style, so a conditional fallback
//   assignment (`if (stale) answer = fallback;`) keeps
//   the unchecked taint on the other path.
//
// Scope decision on negative answers: this detector
// is the zero check (CWE-369). A `!= 0` guard
// suppresses even though a negative int256 answer
// cast to uint256 is a separate hazard; a `> 0` guard
// excludes both. The finding text notes the negative
// case, but no separate negative-answer rule is
// modeled.
//
// CWE-369 (Divide By Zero): the feed answer is the
// divisor and nothing proves it nonzero — the same
// CWE the corpus label carries. Severity medium: the
// priced path reverts while the feed reads zero (a
// liveness failure with funds escrowed against
// pending requests), but no funds move to an
// attacker and recovery is a fresh nonzero round or
// a configuration change.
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
// NOT modeled (pinned by tests, see the doc): an
// answer stored in state and read back in another
// transaction; a check in a modifier body or a base
// contract/library outside the file; the ternary
// fallback form (`answer > 0 ? answer : fallback`);
// try/catch feed reads (the parser drops the
// `returns` bindings); cross-file helper summaries;
// an overloaded internal callee that cannot be
// resolved by name and arity. A finding here is a
// candidate for manual review — the same posture as
// every detector in this repo: a precise,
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

const DETECTOR_NAME = 'solidity-oracle-zero-answer';
const SOL_LANGUAGES = new Set(['solidity', 'sol']);

// Feed reads whose answer element is the taint source:
// the AggregatorV3 tuple (roundId, answer, startedAt,
// updatedAt, answeredInRound) at index 1, and the
// legacy scalar latestAnswer().
const FEED_TUPLE_CALLS = new Set(['latestRoundData', 'getRoundData']);
const FEED_SCALAR_CALLS = new Set(['latestAnswer']);

// Library division helpers whose third argument is the
// divisor (OpenZeppelin Math.mulDiv, Morpho
// MathLib.mulDivDown / mulDivUp).
const MULDIV_CALLS = new Set(['mulDiv', 'mulDivDown', 'mulDivUp']);

// Type-cast callees: uint256(x), int256(x), address(x).
const CAST_CALLEE = /^(u?int\d*|address|bool|bytes\d*|string)$/;

const COMPARISONS = new Set(['<', '>', '<=', '>=', '==', '!=']);

// --- taint ---------------------------------------------------------------
//
// A taint value: { feed: 0|1|2, origins: Set<function
// name>, params: Map<paramIndex, 1|2> }. State 2 is
// unchecked (may be zero), state 1 is checked (a
// dominating zero-excluding guard was seen), 0/absent
// is clean. Merging takes the maximum state (may
// analysis: unchecked on any path is unchecked).

function cleanTaint() {
  return { feed: 0, origins: new Set(), params: new Map() };
}

function feedTaint(originFunction) {
  const taint = cleanTaint();
  taint.feed = 2;
  if (originFunction) taint.origins.add(originFunction);
  return taint;
}

function cloneTaint(taint) {
  return {
    feed: taint.feed,
    origins: new Set(taint.origins),
    params: new Map(taint.params),
  };
}

function mergeTaintInto(target, source) {
  if (source.feed > target.feed) target.feed = source.feed;
  if (source.feed === 2) {
    for (const origin of source.origins) target.origins.add(origin);
  }
  for (const [index, state] of source.params) {
    if (state > (target.params.get(index) || 0)) target.params.set(index, state);
  }
  return target;
}

function mergeTaint(a, b) {
  return mergeTaintInto(cloneTaint(a), b);
}

// Downgrade every unchecked component to checked: the
// value can no longer be zero *because the answer was
// zero* (a dominating guard, or +/- a nonzero literal).
function downgradeTaint(taint) {
  const out = cloneTaint(taint);
  if (out.feed === 2) out.feed = 1;
  for (const [index, state] of out.params) {
    if (state === 2) out.params.set(index, 1);
  }
  return out;
}

function taintSignature(taint) {
  const params = [...taint.params.entries()].sort((a, b) => a[0] - b[0])
    .map(([index, state]) => `${index}:${state}`).join(',');
  return `${taint.feed}[${[...taint.origins].sort().join(',')}](${params})`;
}

// --- findings ------------------------------------------------------------

const IMPACT = 'A feed round carrying answer 0 — a depegged or halted feed, or a zero fallback accepted at configuration time — makes the division panic with division-by-zero (0x12), so every priced call reverts until a nonzero round is published. Requests already paid for stay pending against a pricing path that cannot execute; a negative answer cast to uint256 is the sibling hazard on the same unchecked value.';
const REMEDIATION = 'Reject a zero (and negative) feed answer before it reaches a divisor: require(answer > 0) in the feed-reading helper, or check the value in every caller / in the dividing function before the division. A >= 0 check does not exclude zero and is not a fix.';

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
  const notes = `feed answer read in ${sourceText} reaches the divisor ${site.divisorText} in ${site.function} (contract ${site.contract})${chain} with no dominating zero-excluding check`;
  return {
    finding_id: findingIdFor(DETECTOR_NAME, `${site.contract}:${site.function}:${site.divisorText}`, line, column, 'oracle-zero-answer'),
    title: `Oracle answer used as divisor without a zero check in ${site.function}`,
    vulnerability_type: 'oracle answer division by zero',
    description: `The Chainlink feed answer read in ${sourceText} flows${chain} into the divisor ${site.divisorText} in ${site.function} (contract ${site.contract}, division at ${where}) with no dominating check that excludes zero — a >= 0 check does not. A zero answer panics the division and reverts every priced call.`,
    impact: IMPACT,
    remediation: REMEDIATION,
    severity: 'medium',
    cwe_id: 'CWE-369',
    steps_to_reproduce: [
      'Run `sentinel detect --detector solidity-oracle-zero-answer --input <record.json>` over the record carrying the Solidity source.',
      `Observe the finding for ${site.function} at ${where}.`,
      'Verify out of band whether the feed can actually read zero on a reachable path — a check in a base contract, a library, or a modifier outside this file makes the finding a false positive, and the detector cannot prove any of them statically.',
    ],
    proof_of_concept: `Matched feed answer from ${sourceText} reaching divisor ${site.divisorText} in ${site.function} at ${where} with no zero-excluding check`,
    evidence: [{
      type: 'ast-expression',
      kind: 'oracle-zero-answer',
      function: site.function,
      sourceFunctions: sources,
      viaFunctions: callers,
      contract: site.contract,
      line,
      column,
      divisor: site.divisorText,
      notes,
    }],
    discovery_tool: DETECTOR_NAME,
  };
}

// --- guard recognition ---------------------------------------------------
//
// Which local variables does `condition` prove nonzero
// when it evaluates with the given polarity? Only
// direct comparisons against a numeric literal, &&
// conjunctions (true polarity), || disjunctions (false
// polarity), negation, and internal bool-helper calls
// whose summary proves the argument nonzero.

function numericLiteral(node) {
  if (!node || node.type !== 'Literal' || node.kind !== 'number') return null;
  const scaled = scaledLiteralValue(node);
  return scaled === null ? null : scaled;
}

// For `left <op> right` with one side an identifier and
// the other a numeric literal, does the comparison
// (assumed true) prove the identifier nonzero?
function comparisonProvesNonzero(node) {
  if (!node || node.type !== 'BinaryExpression' || !COMPARISONS.has(node.operator)) return null;
  let name = null;
  let op = node.operator;
  let bound = null;
  if (node.left && node.left.type === 'Identifier') {
    bound = numericLiteral(node.right);
    if (bound === null) return null;
    name = node.left.name;
  } else if (node.right && node.right.type === 'Identifier') {
    bound = numericLiteral(node.left);
    if (bound === null) return null;
    name = node.right.name;
    op = { '<': '>', '>': '<', '<=': '>=', '>=': '<=', '==': '==', '!=': '!=' }[op];
  } else {
    return null;
  }
  // name <op> bound, assumed true.
  const proves = (op === '>' && bound >= 0n)
    || (op === '>=' && bound >= 1n)
    || (op === '!=' && bound === 0n)
    || (op === '<' && bound <= 0n)
    || (op === '<=' && bound <= -1n);
  return proves ? name : null;
}

// The same question for the comparison assumed FALSE:
// `answer <= 0` false proves answer > 0, and so on.
// Implemented by negating the operator.
function comparisonFalseProvesNonzero(node) {
  if (!node || node.type !== 'BinaryExpression' || !COMPARISONS.has(node.operator)) return null;
  const negated = {
    '<': '>=', '>': '<=', '<=': '>', '>=': '<', '==': '!=', '!=': '==',
  }[node.operator];
  return comparisonProvesNonzero({ ...node, operator: negated });
}

function provenNonzeroVars(condition, polarity, ctx) {
  const proven = new Set();
  if (!condition || typeof condition !== 'object') return proven;
  if (condition.type === 'UnaryExpression' && condition.operator === '!') {
    return provenNonzeroVars(condition.argument, !polarity, ctx);
  }
  if (condition.type === 'BinaryExpression' && condition.operator === '&&' && polarity) {
    for (const name of provenNonzeroVars(condition.left, true, ctx)) proven.add(name);
    for (const name of provenNonzeroVars(condition.right, true, ctx)) proven.add(name);
    return proven;
  }
  if (condition.type === 'BinaryExpression' && condition.operator === '||' && !polarity) {
    for (const name of provenNonzeroVars(condition.left, false, ctx)) proven.add(name);
    for (const name of provenNonzeroVars(condition.right, false, ctx)) proven.add(name);
    return proven;
  }
  if (condition.type === 'CallExpression' && polarity) {
    // require(isValid(answer)) — internal bool helper
    // whose summary proves that argument nonzero.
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
    ? comparisonProvesNonzero(condition)
    : comparisonFalseProvesNonzero(condition);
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
  }

  siteKey(node) {
    return `${this.contract.name}|${this.fn.name}|${node.line}|${node.column}`;
  }

  // The shared renderer collapses call arguments to
  // `uint256(...)`; evidence should name the divided-by
  // variable, so a cast divisor renders its operand.
  renderDivisor(node) {
    if (node && node.type === 'CallExpression' && node.callee
      && node.callee.type === 'Identifier' && CAST_CALLEE.test(node.callee.name)
      && (node.arguments || []).length === 1) {
      return `${node.callee.name}(${renderExpression(node.arguments[0])})`;
    }
    return renderExpression(node);
  }

  // A divisor expression carrying unchecked taint:
  // feed taint is a finding at this site; parameter
  // taint is recorded in the summary for callers.
  checkDivisor(taint, node, divisorNode) {
    const key = this.siteKey(node);
    if (taint.feed === 2) {
      this.ctx.recordFinding(key, {
        contract: this.contract.name,
        function: this.fn.name,
        line: node.line,
        column: node.column,
        divisorText: this.renderDivisor(divisorNode),
        origins: new Set(taint.origins),
        via: new Set([this.fn.name]),
      });
    }
    for (const [index, state] of taint.params) {
      if (state !== 2) continue;
      if (!this.summary.dividesByParam.has(index)) {
        this.summary.dividesByParam.set(index, new Map());
      }
      this.summary.dividesByParam.get(index).set(key, {
        contract: this.contract.name,
        function: this.fn.name,
        line: node.line,
        column: node.column,
        divisorText: this.renderDivisor(divisorNode),
      });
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
        return mergeTaint(
          this.asTaint(this.evalExpr(node.consequent, env)),
          this.asTaint(this.evalExpr(node.alternate, env)),
        );
      }
      case 'BinaryExpression':
        return this.evalBinary(node, env);
      case 'AssignmentExpression':
        return this.evalAssignment(node, env);
      case 'CallExpression':
        return this.evalCall(node, env);
      case 'MemberExpression': {
        // A member read is not the answer value itself
        // (struct fields of locals are not modeled), but
        // evaluate the object for nested division sites.
        this.evalExpr(node.object, env);
        if (node.computed) this.evalExpr(node.property, env);
        return cleanTaint();
      }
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
    if (COMPARISONS.has(op) || op === '&&' || op === '||') {
      this.evalExpr(node.left, env);
      this.evalExpr(node.right, env);
      return cleanTaint();
    }
    const left = this.asTaint(this.evalExpr(node.left, env));
    const right = this.asTaint(this.evalExpr(node.right, env));
    if (op === '/' || op === '%') {
      this.checkDivisor(right, node, node.right);
      // The quotient carries the numerator's taint only:
      // x / answer being zero says nothing about answer.
      return left;
    }
    if (op === '+' || op === '-') {
      const leftConst = numericLiteral(node.left);
      const rightConst = numericLiteral(node.right);
      if ((leftConst !== null && leftConst !== 0n) || (rightConst !== null && rightConst !== 0n)) {
        // answer + 1 is zero only when answer is -1, not
        // when the answer is zero.
        return downgradeTaint(mergeTaint(left, right));
      }
      return mergeTaint(left, right);
    }
    if (op === '**') return left;
    return mergeTaint(left, right);
  }

  evalAssignment(node, env) {
    const value = this.evalExpr(node.right, env);
    if (node.operator !== '=') {
      // Compound assignment (answer /= x, total +=
      // answer): the left side is read and written. A
      // compound division's divisor is the right side.
      const right = this.asTaint(value);
      if (node.operator === '/=' || node.operator === '%=') {
        this.checkDivisor(right, node, node.right);
      }
      if (node.left && node.left.type === 'Identifier') {
        const current = env.get(node.left.name) || cleanTaint();
        const merged = node.operator === '/=' || node.operator === '%='
          ? cloneTaint(current)
          : mergeTaint(current, right);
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
      return {
        tuple: [cleanTaint(), feedTaint(this.fn.name), cleanTaint(), cleanTaint(), cleanTaint()],
      };
    }
    if (name && FEED_SCALAR_CALLS.has(name)) {
      for (const arg of args) this.evalExpr(arg, env);
      return feedTaint(this.fn.name);
    }
    if (name && MULDIV_CALLS.has(name) && args.length >= 3) {
      const a = this.asTaint(this.evalExpr(args[0], env));
      const b = this.asTaint(this.evalExpr(args[1], env));
      const divisor = this.asTaint(this.evalExpr(args[2], env));
      for (let i = 3; i < args.length; i += 1) this.evalExpr(args[i], env);
      this.checkDivisor(divisor, node, args[2]);
      return mergeTaint(a, b);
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
      // (SafeCast.toUint256(answer) and friends).
      let merged = cleanTaint();
      for (const taint of argTaints) merged = mergeTaint(merged, taint);
      return merged;
    }

    // Passing an unchecked value into a parameter the
    // callee divides by: feed taint is a finding at the
    // callee's division site; parameter taint extends
    // this function's summary.
    for (const [index, sites] of summary.dividesByParam) {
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
          if (!this.summary.dividesByParam.has(paramIndex)) {
            this.summary.dividesByParam.set(paramIndex, new Map());
          }
          this.summary.dividesByParam.get(paramIndex).set(key, site);
        }
      }
    }
    // Return taint: the callee's own feed taint stands;
    // a parameter flowing to the return contributes the
    // minimum of the summary state and the argument
    // state (either side checked means checked).
    const mapped = summary.returnTaint.map((returnTaint) => {
      const out = cleanTaint();
      out.feed = returnTaint.feed;
      if (returnTaint.feed === 2) {
        for (const origin of returnTaint.origins) out.origins.add(origin);
      }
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
      case 'UncheckedBlock':
        this.processStatements(statement.body, env);
        return;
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
              sanitizeEnv(env, provenNonzeroVars(condition, true, this.ctx));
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
        sanitizeEnv(consequentEnv, provenNonzeroVars(statement.test, true, this.ctx));
        this.processStatement(statement.consequent, consequentEnv);
        const alternateEnv = cloneEnv(env);
        sanitizeEnv(alternateEnv, provenNonzeroVars(statement.test, false, this.ctx));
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
  // environment so a division before a guard is still
  // seen unchecked on the second iteration.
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
// the parameter nonzero (`return answer > 0;`, or the
// if-return-false / return-true shape).
// revertCheckParams: a top-level guard reverts unless
// the parameter is nonzero (`require(answer > 0);` or
// `if (answer <= 0) revert ...;` as a top-level
// statement).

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
    const names = provenNonzeroVars(condition, polarity, { resolveCall: () => null, summaries: new Map() });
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
  // if (answer <= 0) return false; return true;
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
  const divides = [...summary.dividesByParam.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([index, sites]) => `${index}:[${[...sites.keys()].sort().join(',')}]`)
    .join(';');
  return `${returns}|${divides}`;
}

function analyzeContract(contract, allFunctions) {
  const functions = (contract.functions || []).filter((fn) => fn.body);
  const summaries = new Map();
  for (const fn of functions) {
    const summary = {
      returnTaint: [],
      dividesByParam: new Map(),
      boolCheckParams: new Set(),
      revertCheckParams: new Set(),
    };
    computeCheckSummaries(fn, summary);
    summaries.set(fn, summary);
  }

  const resolveCall = (call) => {
    const name = callName(call);
    if (!name) return null;
    if (FEED_TUPLE_CALLS.has(name) || FEED_SCALAR_CALLS.has(name)
      || MULDIV_CALLS.has(name) || CAST_CALLEE.test(name)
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
// oracle-dependence pattern (batch / single, content cap,
// finding cap, ids from the record, normalization through
// normalizeRawFinding) but it is its OWN function: those
// envelopes are specific to their detectors' analyses,
// and this detector's scanRecord parses Solidity and runs
// the oracle-zero-answer analysis instead.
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
function solidityOracleZeroAnswerDetector(input, defaults) {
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

module.exports = solidityOracleZeroAnswerDetector;
module.exports.solidityOracleZeroAnswerDetector = solidityOracleZeroAnswerDetector;
module.exports.analyzeSolidity = analyzeSolidity;
module.exports.DETECTOR_NAME = DETECTOR_NAME;
module.exports.MAX_CONTENT_CHARS = MAX_CONTENT_CHARS;
module.exports.MAX_FINDINGS_PER_RECORD = MAX_FINDINGS_PER_RECORD;
module.exports.findingIdFor = (sink, lineNumber, column, kind) => (
  findingIdFor(DETECTOR_NAME, sink, lineNumber, column, kind)
);
