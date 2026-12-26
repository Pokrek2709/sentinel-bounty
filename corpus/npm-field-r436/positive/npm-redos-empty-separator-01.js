'use strict';
// Parameter list parser: empty-able class then empty-able
// separator group partitions a separator run ambiguously.
const PARAMS_RE = /[a-zA-Z0-9]*(?:;[a-zA-Z0-9]*)*$/;
function parseParams(value) {
  return PARAMS_RE.test(value);
}
module.exports = { parseParams };
