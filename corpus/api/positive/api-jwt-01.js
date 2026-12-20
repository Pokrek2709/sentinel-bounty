const jwt = require('jsonwebtoken');
function verifyToken(token) {
  return jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['none', 'HS256'] });
}
module.exports = { verifyToken };
