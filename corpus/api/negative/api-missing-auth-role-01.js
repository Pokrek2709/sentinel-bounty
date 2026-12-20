const express = require('express');
const { requireAuth, requireRole } = require('./auth');
const User = require('./models/user');
const router = express.Router();
router.delete('/api/admin/users/:id', requireAuth, requireRole('admin'), async (req, res) => {
  await User.deleteOne({ _id: req.params.id });
  return res.status(204).send();
});
module.exports = router;
