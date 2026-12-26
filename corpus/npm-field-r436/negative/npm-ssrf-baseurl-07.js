'use strict';
const axios = require('axios');
const api = axios.create({ baseURL: 'https://api.example.com' });
// Configured baseURL in the same file.
async function loadProfile(profileId) {
  const res = await api.axios.get(`/${profileId}`);
  return res.data;
}
module.exports = { loadProfile };
