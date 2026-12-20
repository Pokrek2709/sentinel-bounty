const express = require('express');
const cors = require('cors');
const app = express();
app.use(cors({ origin: '*', credentials: true }));
app.get('/api/me', (req, res) => res.json({ ok: true }));
module.exports = app;
