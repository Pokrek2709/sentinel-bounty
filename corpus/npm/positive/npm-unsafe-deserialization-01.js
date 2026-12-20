'use strict';
const serialize = require('node-serialize');
// Session restore from a client-supplied payload.
function restoreSession(payload) {
  return serialize.unserialize(payload);
}
module.exports = { restoreSession };
