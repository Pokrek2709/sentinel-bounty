'use strict';
// Non-empty inner class: each separator group consumes at
// least one character, the other patched ansi-regex branch.
const PARAMS_RE = /[a-zA-Z0-9]*(?:;[a-zA-Z0-9]+)*$/;
function parseParams(value) {
  return PARAMS_RE.test(value);
}
module.exports = { parseParams };
