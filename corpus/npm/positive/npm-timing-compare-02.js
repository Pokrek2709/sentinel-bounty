'use strict';
// Webhook signature check.
function verifySignature(providedSignature, storedSignature) {
  if (providedSignature !== storedSignature) return false;
  return true;
}
module.exports = { verifySignature };
