const express = require('express');
const { requireAuth } = require('./auth');
const User = require('./models/user');
const router = express.Router();
router.put('/api/profile', requireAuth, async (req, res) => {
  const user = await User.findByIdAndUpdate(req.user.id, req.body, { new: true });
  return res.json(user);
});
module.exports = router;
