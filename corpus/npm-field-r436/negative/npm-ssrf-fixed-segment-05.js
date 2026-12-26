'use strict';
const axios = require('axios');
// Fixed first path segment: interpolation cannot become
// protocol-relative.
async function loadProfile(profileId) {
  const res = await axios.get(`/users/${profileId}`);
  return res.data;
}
module.exports = { loadProfile };
