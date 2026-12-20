'use strict';
// Remote config loader: fetches whatever URL the caller passes.
async function loadRemoteConfig(url) {
  const res = await fetch(url);
  return res.json();
}
module.exports = { loadRemoteConfig };
