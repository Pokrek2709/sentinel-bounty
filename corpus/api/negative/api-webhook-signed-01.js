const express = require('express');
const stripe = require('stripe')(process.env.STRIPE_KEY);
const { markPaid } = require('./billing');
const router = express.Router();
router.post('/webhooks/billing', express.raw({ type: 'application/json' }), async (req, res) => {
  const signature = req.headers['stripe-signature'];
  const event = stripe.webhooks.constructEvent(req.body, signature, process.env.WEBHOOK_SECRET);
  if (event.type === 'invoice.paid') await markPaid(event.data.object.invoiceId);
  return res.json({ received: true });
});
module.exports = router;
