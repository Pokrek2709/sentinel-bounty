'use strict';
const vm = require('node:vm');
// Template expression runner.
function runExpression(code, context) {
  return vm.runInNewContext(code, context);
}
module.exports = { runExpression };
