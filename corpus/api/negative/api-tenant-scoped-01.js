const express = require('express');
const { requireAuth } = require('./auth');
const Project = require('./models/project');
const router = express.Router();
router.get('/api/projects', requireAuth, async (req, res) => {
  const projects = await Project.find({ tenantId: req.user.tenantId });
  return res.json(projects);
});
module.exports = router;
