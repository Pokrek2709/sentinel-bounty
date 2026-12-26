'use strict';
const axios = require('axios');
// First path segment interpolated: a value starting with /
// becomes a protocol-relative URL to another host.
async function loadProfile(profileId) {
  const res = await axios.get(`/${profileId}`);
  return res.data;
}
module.exports = { loadProfile };
