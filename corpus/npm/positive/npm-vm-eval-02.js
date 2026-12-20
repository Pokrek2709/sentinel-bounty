'use strict';
// Rule evaluator compiling caller-supplied expressions.
function compileRule(expr) {
  const fn = new Function('input', 'return (' + expr + ')');
  return fn;
}
module.exports = { compileRule };
