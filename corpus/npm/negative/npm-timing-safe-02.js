'use strict';
const crypto = require('node:crypto');
// Webhook signature check over digests, constant time.
function verifySignature(providedSignature, storedSignature) {
  const a = crypto.createHash('sha256').update(String(providedSignature)).digest();
  const b = crypto.createHash('sha256').update(String(storedSignature)).digest();
  return crypto.timingSafeEqual(a, b);
}
module.exports = { verifySignature };
