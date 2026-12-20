const express = require('express');
const User = require('./models/user');
const router = express.Router();
router.post('/api/session/check', async (req, res) => {
  const user = await User.findOne({ username: req.body.username, password: req.body.password });
  if (!user) return res.status(401).json({ error: 'invalid credentials' });
  return res.json({ ok: true });
});
module.exports = router;
