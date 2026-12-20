const express = require('express');
const { requireAuth } = require('./auth');
const logger = require('./logger');
const { buildReport } = require('./report');
const router = express.Router();
router.get('/api/report', requireAuth, async (req, res) => {
  try {
    return res.json(await buildReport(req.user.id));
  } catch (err) {
    logger.error(err);
    return res.status(500).json({ error: 'internal error' });
  }
});
module.exports = router;
