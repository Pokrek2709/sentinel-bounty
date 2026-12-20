'use strict';
// Slug checker without nested quantifiers.
function isSlug(value) {
  return /^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(value);
}
module.exports = { isSlug };
