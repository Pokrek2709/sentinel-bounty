'use strict';
// Heading grammar: lazy dot span closed by an optional
// backreference group is line-bounded and scales linearly
// (highlight.js asciidoc sweep r438); only the any-char
// [\s\S] lazy span is the r436 ReDoS shape.
const HEADING_RE = /^(={1,6})[ \t].+?([ \t]\1)?$/;
function isHeading(line) {
  return HEADING_RE.test(line);
}
module.exports = { isHeading };
