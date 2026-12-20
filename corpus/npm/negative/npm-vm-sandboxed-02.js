'use strict';
const vm = require('node:vm');
// Fixed script in a frozen context with code generation disabled.
const SCRIPT = new vm.Script('1 + 2');
function runFixed() {
  const context = vm.createContext(Object.freeze({}), {
    codeGeneration: { strings: false, wasm: false },
  });
  return SCRIPT.runInContext(context);
}
module.exports = { runFixed };
