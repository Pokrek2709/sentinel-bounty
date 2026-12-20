'use strict';
// Username validator: single anchored linear class.
const USERNAME_RE = /^[a-zA-Z0-9_]{3,32}$/;
function isValidUsername(name) {
  return USERNAME_RE.test(name);
}
module.exports = { isValidUsername };
