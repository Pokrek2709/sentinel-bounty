'use strict';
const crypto = require('node:crypto');
// API key check with a constant-time comparison.
function isAuthorized(providedApiKey, expectedApiKey) {
  const a = Buffer.from(String(providedApiKey));
  const b = Buffer.from(String(expectedApiKey));
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}
module.exports = { isAuthorized };
