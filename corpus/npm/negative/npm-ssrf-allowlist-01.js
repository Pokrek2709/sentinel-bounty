'use strict';
// Remote config loader restricted to an allowlist of hosts.
const ALLOWED_HOSTS = new Set(['config.example.com']);
async function loadRemoteConfig(url) {
  const parsed = new URL(url);
  if (!ALLOWED_HOSTS.has(parsed.hostname)) {
    throw new Error('host not allowed');
  }
  const res = await fetch(parsed);
  return res.json();
}
module.exports = { loadRemoteConfig };
