'use strict';
// Backreference without a lazy any-char span.
const DUP_RE = /\b([a-z]+)\s+\1\b/;
function hasDuplicateWord(text) {
  return DUP_RE.test(text);
}
module.exports = { hasDuplicateWord };
