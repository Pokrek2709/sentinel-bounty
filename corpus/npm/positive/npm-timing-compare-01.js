'use strict';
// API key check for the package's HTTP helper.
function isAuthorized(providedApiKey, expectedApiKey) {
  return providedApiKey === expectedApiKey;
}
module.exports = { isAuthorized };
