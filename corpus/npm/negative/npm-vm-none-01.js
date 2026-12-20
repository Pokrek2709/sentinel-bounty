'use strict';
// Rule evaluator over a fixed operator table, no code execution.
const OPERATORS = {
  gt: (a, b) => a > b,
  lt: (a, b) => a < b,
  eq: (a, b) => a === b,
};
function evaluateRule(op, a, b) {
  const fn = OPERATORS[op];
  if (!fn) throw new Error('unknown operator');
  return fn(a, b);
}
module.exports = { evaluateRule };
