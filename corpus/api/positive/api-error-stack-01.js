const express = require('express');
const { requireAuth } = require('./auth');
const { buildReport } = require('./report');
const router = express.Router();
router.get('/api/report', requireAuth, async (req, res) => {
  try {
    return res.json(await buildReport(req.user.id));
  } catch (err) {
    return res.status(500).json({ error: err.stack });
  }
});
module.exports = router;
