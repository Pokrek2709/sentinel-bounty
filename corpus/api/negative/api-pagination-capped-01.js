const express = require('express');
const { requireAuth } = require('./auth');
const Item = require('./models/item');
const router = express.Router();
router.get('/api/items', requireAuth, async (req, res) => {
  const limit = Math.min(parseInt(req.query.limit, 10) || 50, 100);
  const items = await Item.find({ status: 'active' }).limit(limit);
  return res.json(items);
});
module.exports = router;
