'use strict';
// Lazy span closed by a fixed literal, no backreference.
const BLOCK_RE = /<<block>>([\s\S]*?)<<\/block>>/g;
function parseBlocks(text) {
  return [...text.matchAll(BLOCK_RE)];
}
module.exports = { parseBlocks };
