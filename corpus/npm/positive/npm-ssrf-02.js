'use strict';
const https = require('node:https');
// Webhook tester: GETs a caller-supplied target.
function pingTarget(targetUrl, done) {
  https.get(targetUrl, (res) => done(null, res.statusCode));
}
module.exports = { pingTarget };
