const express = require('express');
const { markPaid } = require('./billing');
const router = express.Router();
router.post('/webhooks/billing', express.json(), async (req, res) => {
  const event = req.body;
  if (event.type === 'invoice.paid') await markPaid(event.data.invoiceId);
  return res.json({ received: true });
});
module.exports = router;
