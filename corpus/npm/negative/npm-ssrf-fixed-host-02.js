'use strict';
// Status checker against a fixed first-party host.
async function fetchStatus(id) {
  const res = await fetch('https://status.example.com/check/' + encodeURIComponent(id));
  return res.json();
}
module.exports = { fetchStatus };
