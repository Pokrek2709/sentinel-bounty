const express = require('express');
const { requireAuth } = require('./auth');
const db = require('./db');
const router = express.Router();
router.get('/api/users/:id/orders', requireAuth, async (req, res) => {
  const rows = await db.query('SELECT * FROM orders WHERE user_id = ?', [req.params.id]);
  return res.json(rows);
});
module.exports = router;
