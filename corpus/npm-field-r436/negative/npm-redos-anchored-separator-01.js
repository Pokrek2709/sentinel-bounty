'use strict';
// Anchored first class: separator group cannot partition
// an empty prefix, the patched ansi-regex shape.
const PARAMS_RE = /[a-zA-Z0-9]+(?:;[a-zA-Z0-9]*)*$/;
function parseParams(value) {
  return PARAMS_RE.test(value);
}
module.exports = { parseParams };
