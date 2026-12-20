'use strict';
// Username validator shipped in the package.
const USERNAME_RE = /^([a-zA-Z0-9]+)+$/;
function isValidUsername(name) {
  return USERNAME_RE.test(name);
}
module.exports = { isValidUsername };
