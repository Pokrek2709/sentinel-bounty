const express = require('express');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcrypt');
const User = require('./models/user');
const router = express.Router();
const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 5 });
router.post('/api/login', loginLimiter, async (req, res) => {
  const user = await User.findOne({ email: String(req.body.email) });
  const ok = user && await bcrypt.compare(String(req.body.password), user.passwordHash);
  if (!ok) return res.status(401).json({ error: 'invalid credentials' });
  return res.json({ ok: true });
});
module.exports = router;
