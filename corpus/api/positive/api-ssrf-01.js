const express = require('express');
const { requireAuth } = require('./auth');
const router = express.Router();
router.post('/api/fetch-url', requireAuth, async (req, res) => {
  const target = req.body.url;
  const upstream = await fetch(target);
  return res.json({ status: upstream.status, body: await upstream.text() });
});
module.exports = router;
