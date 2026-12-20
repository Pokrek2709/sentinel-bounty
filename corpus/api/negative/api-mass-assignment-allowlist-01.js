const express = require('express');
const { requireAuth } = require('./auth');
const User = require('./models/user');
const router = express.Router();
router.put('/api/profile', requireAuth, async (req, res) => {
  const { displayName, email } = req.body;
  const user = await User.findByIdAndUpdate(req.user.id, { displayName, email }, { new: true });
  return res.json(user);
});
module.exports = router;
