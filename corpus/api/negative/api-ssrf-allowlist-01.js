const express = require('express');
const { requireAuth } = require('./auth');
const router = express.Router();
const ALLOWED_HOSTS = new Set(['api.example.com', 'cdn.example.com']);
router.post('/api/fetch-url', requireAuth, async (req, res) => {
  const target = new URL(req.body.url);
  if (!ALLOWED_HOSTS.has(target.hostname)) return res.status(400).json({ error: 'host not allowed' });
  const upstream = await fetch(target);
  return res.json({ status: upstream.status });
});
module.exports = router;
