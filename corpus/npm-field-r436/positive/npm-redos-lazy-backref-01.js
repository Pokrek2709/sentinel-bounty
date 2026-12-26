'use strict';
// Block parser: lazy any-char span closed by a backreference
// retries the closing marker at every position.
const BLOCK_RE = /<<([a-z]+)>>([\s\S]*?)<<\/\1>>/g;
function parseBlocks(text) {
  return [...text.matchAll(BLOCK_RE)];
}
module.exports = { parseBlocks };
