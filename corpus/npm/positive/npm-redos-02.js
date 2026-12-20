'use strict';
// Slug checker with nested quantifiers over the same class.
function isSlug(value) {
  return /^(\w+\s?)*$/.test(value);
}
module.exports = { isSlug };
