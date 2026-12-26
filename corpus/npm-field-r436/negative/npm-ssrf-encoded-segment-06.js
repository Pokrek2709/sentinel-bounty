'use strict';
const axios = require('axios');
// Encoded first segment: a leading slash is percent-encoded.
async function loadProfile(profileId) {
  const res = await axios.get(`/${encodeURIComponent(profileId)}`);
  return res.data;
}
module.exports = { loadProfile };
