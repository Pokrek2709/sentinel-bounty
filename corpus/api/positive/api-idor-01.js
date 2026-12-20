const express = require('express');
const { requireAuth } = require('./auth');
const Invoice = require('./models/invoice');
const router = express.Router();
router.get('/api/invoices/:id', requireAuth, async (req, res) => {
  const invoice = await Invoice.findById(req.params.id);
  if (!invoice) return res.status(404).json({ error: 'not found' });
  return res.json(invoice);
});
module.exports = router;
